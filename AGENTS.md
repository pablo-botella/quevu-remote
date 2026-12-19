# quevu-remote - agent notes

Go package `github.com/pablo-botella/quevu-remote`, imported as `qremote`.
Standard library only, no cgo. Files:

- `key.go`, `token.go`: `Key`, `Keyring`, `Grant`, `Grants`, `Peer`, and
  their one-line forms.
- `seal.go`: the format of what travels (the comment at the top is the
  reference), the derivation of the keys of each use, `Refused`.
- `call.go`: `Caller`, `Acceptor`, the `http.RoundTripper` and the
  handler of calls, and the memory of the calls already taken.
- `ws.go`: the WebSocket, written here and no more of it than a stream
  needs. `stream.go`: `Conn`, `Dial`, `Listener` and the agreement of the
  two ends.
- `server.go`: `Server`, the door of its own.
- `cmd/quevu-remote`: makes keys and tokens.

What was decided, and is not to be changed without asking:

- It owns all the security between two machines. `quevu-wire` and
  `quevu-forward` go on top unchanged and know nothing of it; nothing of
  quevu is imported here, so that anything else can use it.
- HTTPS outside, and inside a second seal with shared keys: several, each
  with a number and an end, handed over by hand and never through the
  channel. Tokens are another thing: who calls and what it may do, and
  the acceptor keeps only their hashes.
- A door of its own is preferred; it can also hang from a mux that
  exists. Addresses come from the configuration of the program.
- Every option that lowers the protection is asked for by name (`Plain`)
  and its risk is written where it is set.

Rules of the code that a change must keep:

- A key of one use is never used twice with the same nonce: a call has
  its own salt, an answer its own random nonce, a stream a counter each
  way.
- Before the caller has proved it has the key, it is answered in the
  clear and told little; after, everything is sealed.
- Nothing that is not sealed by a key in force, with a token that may,
  reaches a handler or `Accept`.
- A call is taken once. What an acceptor remembers of the calls it took
  starts when it did (`began`), so it takes none that says it was made
  before that. The README says what this leaves open ("A call sent
  again"): do not write that a call cannot be sent again.
- Once a stream runs only its `writer` sends on it, and whoever reads
  never does, not even the answer to a ping: with the road full both
  ways each end would wait for the other to read. There is a test for it.
- The end of a stream is a sealed message. A close of the WebSocket or of
  the connection without it is an error for whoever reads.

Tests: `go test ./...`, and with `-race`. `TestAgainstTheWebSocketOfNode`
needs a `node` with `WebSocket` (22 or later) and is skipped without one.
`TestAgainstAnEchoServer` needs `QREMOTE_WS_ECHO` with the address of a
server that echoes binary messages and accepts the subprotocol
`quevu-remote`. The benchmarks (`-bench .`) measure a stream and a call
over HTTPS on the machine.

## Keys and tokens

Two things are needed, and they are not the same thing.

**A shared key** says "this is one of ours". The two machines have the
same one. It has a number, which travels in the clear and says which key
something was sealed with, and an end, after which nobody takes it. It
gets from one machine to the other **by hand**: never through the channel
it protects.

**A token** says who calls and what that one may do. Whoever calls has
the token; whoever accepts has only its **grant**: the name, what it may
do and the hash of the token. Somebody who reads the list of grants
cannot call with any of them.

The command makes both:

```
$ quevu-remote key -id 1 -days 90
1 2027-03-19T10:00:00Z 3q2+7wAA...=

$ quevu-remote token -name panel -can view,operate
token 9hK2...        <- for whoever calls
grant panel view,operate 5f0c...   <- for whoever accepts
```

and the package reads those lines. Where a program keeps them is its own
business: a file, its configuration, the environment.

```go
key, err := qremote.ParseKey(line)     // "1 2027-03-19T10:00:00Z 3q2+..."
grant, err := qremote.ParseGrant(line) // "panel view,operate 5f0c..."

keys, err := qremote.NewKeyring(key1, key2)
grants, err := qremote.NewGrants(grant1, grant2)
```

| | |
|---|---|
| `NewKey(id, expires)` | A key with a secret nobody can guess |
| `ParseKey(line)`, `Key.String()` | A key in one line: number, end, secret in base64 |
| `NewKeyring(keys...)`, `Keyring.Set(keys...)` | The keys of a machine; `Set` changes them while it runs |
| `Keyring.IDs(at)` | The numbers of the keys in force at a moment |
| `NewToken(name, can...)` | A token and its grant |
| `ParseGrant(line)`, `Grant.String()` | A grant in one line: name, words with commas (or `-`), hash, and maybe an end |
| `NewGrants(grants...)`, `Grants.Set(grants...)` | Who is accepted; `Set` changes it while it runs |
| `HashToken(token)` | The hash a grant keeps |
| `ParseEnd(text)` | An end: a moment like `2027-03-01T00:00:00Z`, or a day like `2027-03-01`, its first moment in UTC |

**Changing a key without stopping anything.** Several keys can be in
force at once, so the next one is handed out while the one before is
still in use: key 1 ends in January, key 2 in March, and both machines
get key 2 any day before January. Whoever sends uses, of the keys in
force, **the one that ends first**; whoever accepts takes what is sealed
with **any** that is in force. A key in its last minute is left aside if
there is another, since two clocks never agree to the second.
`Keyring.Set` puts the new list in a program that is running.

**What a token may do** is a list of words. `View`, `Operate` and
`SendLogs` (`"view"`, `"operate"`, `"logs"`) are the ones quevu uses; a
program may give its tokens other words of its own and ask for them. Each
address asks for one word, or for none, and then any token that is
accepted will do. A grant may have an end too.

## A call

A call is an HTTP request and its response. Neither the client nor the
handler knows it travelled sealed.

```go
// Where it accepts: any http.Handler, behind Handler.
mux.Handle("/logs/in", acceptor.Handler(receiver, qremote.SendLogs))

// Where it calls: any http.Client, over Transport.
client := caller.Client()
resp, err := client.Post("https://www.example.com:8443/logs/in", "application/json", body)
```

The whole request goes inside the seal: method, query, headers and body.
Outside there is a `POST` to the same address, with no query. The handler
sees the request as if it had been made to it, and
`qremote.PeerOfRequest(r)` tells it who calls:

```go
who, ok := qremote.PeerOfRequest(r) // who.Name, who.Can, who.May("operate"), who.Addr
```

| | |
|---|---|
| `Caller.Transport(base)` | An `http.RoundTripper`; `base` carries the sealed requests, nil is `http.DefaultTransport` |
| `Caller.Client()` | An `http.Client` over it, which checks the certificate as `Caller.TLS` says |
| `Acceptor.Handler(next, need)` | An `http.Handler` that gives `next` the requests of tokens that may do `need` |
| `PeerOfRequest(r)` | Who made the call |

- **A call that is refused is an error**, a `*qremote.Refused`, with the
  reason in words: `the token is not for "logs"`, `key 1 has expired`.
  `Proven` says the refusal came sealed, so it is of whoever has the key;
  one that is not could be of anybody on the way.
- **What is not a sealed call never reaches the handler.**
- **A call is taken once.** It carries its moment, and one that arrives
  again is refused; one whose moment is more than `Acceptor.Window` away
  (five minutes) is refused too. So the clocks of the two machines must
  be within that of each other, and the refusal says so when they are
  not. Only the arrival of the call is timed: its answer may take as long
  as it needs.
- **An acceptor remembers the calls it took since it started**, and no
  further back. So a call that says it was made before that is refused
  too, and is to be made again: for a moment after an acceptor starts, a
  caller whose clock runs behind it is told to call again. See "A call
  sent again" below for what this does not cover.
- **A call is taken where it was made to.** The path is inside the seal,
  and a call that arrives at another address is refused. If something in
  front takes away the start of the path before the request arrives, as
  `http.StripPrefix` does, say which in `Acceptor.Prefix`.
- **A call is whole in memory**, at both ends: at most `Acceptor.MaxCall`
  and `Caller.MaxAnswer`, 16 MiB each unless they say otherwise. What is
  larger, or has no end, goes by a stream.
- `Acceptor.Refused` is told of everything that was not accepted: where
  it came from, the address, the name of the token if it got that far,
  and the reason.

## A stream

A stream is a `net.Conn` that stays open: what is written at one end is
read at the other, in order.

```go
// Where it accepts.
panel := acceptor.Listen(qremote.View)
mux.Handle("/panel", panel)
for {
	conn, err := panel.Accept() // net.ErrClosed after panel.Close()
	who, _ := qremote.PeerOfConn(conn)
	go serve(conn, who)
}

// Where it calls.
conn, err := caller.Dial(ctx, "https://www.example.com:8443/panel")
```

| | |
|---|---|
| `Acceptor.Listen(need)` | A `*Listener`: an `http.Handler` to put at an address, and a `net.Listener` |
| `Caller.Dial(ctx, address, more...)` | A `net.Conn`. With several addresses, the first that answers |
| `PeerOfConn(conn)` | Who called, at the end that accepted |

- **It travels in a WebSocket**, which is what goes through the proxies
  and the web servers that may be in front. The address is of `https`, or
  of `wss`, which is the same. Whatever is in front has to let a
  WebSocket through, over HTTP/1.1.
- **The end is said, sealed.** When the other end closes, `Read` gives
  `io.EOF`. If the stream is cut by anything else, `Read` gives another
  error: nobody in between can make a stream look finished when it is
  not.
- **`Close` waits a moment**, two seconds at most, for the other end to
  have read what was sent. A stream that is cut before that, by this end
  or by anything on the way, does not look finished at the other.
- **Each end says it is there every twenty seconds**, so that nothing on
  the way closes a stream for being quiet, and one that hears nothing for
  a minute takes the other for gone.
- **`Write` returns when the stream has taken what it was given**, not
  when it has arrived, as with any connection. `Close` sends what was
  still in hand before it says goodbye.
- **`Read` and `Write` have their deadlines**, as any `net.Conn`, and one
  that runs out breaks nothing: what `Write` said it had written will
  arrive, and the rest can be written again.
- A stream that was accepted goes on until it is closed, also if its key
  or its token ends in the meantime.

## With quevu

`quevu-wire` and `quevu-forward` go on top as they are: they take a
`net.Listener`, a connection and an `http.Client`, and that is what this
gives them.

```go
// The panel of a program, seen from another machine.
panel := acceptor.Listen(qremote.View)
mux.Handle("/panel", panel)
go qwire.Serve(panel, controller)

conn, err := caller.Dial(ctx, "https://www.example.com:8443/panel")
client, err := qwire.NewClient(conn)
```

To let some tokens look and others operate, accept the streams yourself
and give each one the controller it may have:

```go
conn, _ := panel.Accept()
var c qkernel.Controller = controller
if who, _ := qremote.PeerOfConn(conn); !who.May(qremote.Operate) {
	c = viewOnly{controller} // a Controller whose Start and Stop refuse
}
go qwire.ServeConn(conn, c)
```

```go
// Logs sent to be kept.
receiver, _ := qforward.NewReceiver(qforward.ReceiverConfig{
	Into: into,
	Sender: func(r *http.Request) (string, error) { // who sends, as the channel knows it
		who, _ := qremote.PeerOfRequest(r)
		return who.Name, nil
	},
})
mux.Handle("/logs/in", acceptor.Handler(receiver, qremote.SendLogs))

transport := qforward.HTTP("https://www.example.com:8443/logs/in", "shop-1", caller.Client())
```

## A door of its own, or one that exists

The handlers of an `Acceptor` can be put on any mux. A door of its own is
the better way, with nothing else behind it that could be reached through
it, and `Server` is that door: a web server for these addresses alone.

```go
srv := &qremote.Server{Addr: ":8443", Cert: "cert.pem", Key: "key.pem"}
srv.Handle("/panel", panel)
srv.Handle("/logs/in", acceptor.Handler(receiver, qremote.SendLogs))
err := srv.ListenAndServe() // http.ErrServerClosed after Shutdown or Close
```

`Server.TLS` takes a `*tls.Config` instead of the two files. The address
it listens at, like the one a caller calls, comes from the configuration
of the program.

**Without HTTPS**, only when it is asked for: `Server.Plain` and
`Caller.Plain`. It is for a machine that has the HTTPS in front, in a
proxy of its own. What travels is still sealed and nobody can read it or
change it, but anybody on the way sees which addresses are called, when
and how much it weighs, can cut it, and can copy a call to send it again
(see "A call sent again").

**A certificate nobody else vouches for** works: give the caller a
`tls.Config` that trusts it in `Caller.TLS`.

## What it protects, and what it does not

- **Whoever is in the middle** and opens the HTTPS, a proxy, a tunnel of
  somebody else, a certificate that should not have been given: it sees
  the address that is called, when, and how much travels. It does not see
  the request nor the answer, nor the token, and it cannot change them
  nor answer in the place of the other end. It can copy a call and send
  it again.
- **A call sent again** is refused by the acceptor that took it, for as
  long as that acceptor runs, and its answer could not be read anyway.
  Two cases are not covered. An acceptor that starts again refuses the
  calls made before it started, by what each one says; one made in its
  last moments by a caller whose clock runs ahead, by more than the time
  the acceptor was stopped, would be taken again. And two machines that
  accept with the same keys at the same path each remember their own
  calls: a copy of a call made to one is taken by the other, within the
  five minutes. Where a call taken twice would do harm, give it a number
  of its own that the handler can recognize, or use a stream: a stream
  cannot be sent again.
- **Whoever has a shared key** can talk to the acceptor, and can pass for
  it before a caller. It still needs a token to be accepted. A key that
  has leaked is taken out with `Keyring.Set` on both machines; that is
  what the ends of the keys are for, and why there can be several.
- **Whoever has a token and no key** has nothing.
- **Whoever has a key and a token** is that caller. Take the grant out
  of the list.
- **What was recorded yesterday.** The seal has no secrecy of its own
  beyond the shared key: somebody who recorded what travelled, opened the
  HTTPS then, and gets the key later, reads it. The HTTPS around it does
  have that kind of secrecy.
- **The clocks.** Calls need the two clocks within five minutes of each
  other, and the keys end by the clock of each machine. Streams do not
  depend on the clock, but for the end of the key they begin with.
- **It was written and tested by one author and read by nobody else.**
  The pieces are the standard ones of Go; how they are put together is in
  "What travels", for anybody who wants to check it.

## What travels

For whoever writes the other end in another language. Numbers are
big-endian; the cipher is AES-256-GCM, and the keys of each use come from
the shared key by HKDF-SHA256.

**A call** is the body of a `POST` with `Content-Type:
application/x-quevu-remote`:

```
"QVR1" 'C' | key number, 4 bytes | salt, 32 bytes at random | sealed
```

sealed with `HKDF(shared key, salt, "quevu-remote call")`, 32 bytes, and
a nonce of twelve zeros: the key is of this call alone. The 41 bytes
before it are authenticated with it. Inside:

```
the moment, 8 bytes: milliseconds since 1970 | length of the token, 2 bytes | the token
| the HTTP request as it is written on a wire: "POST /path?query HTTP/1.1", headers, blank line, body
```

**Its answer** comes with status 200 and the same `Content-Type`:

```
"QVR1" 'A' or 'R' | nonce, 12 bytes at random | sealed
```

sealed with `HKDF(shared key, the salt of the call, "quevu-remote
answer")` and that nonce; the 17 bytes before it are authenticated.
Inside an `A` is the HTTP response as it is written on a wire; inside an
`R`, the reason of a refusal, in words. A refusal before the key is
known comes in the clear: another status, `text/plain`, and a header
`X-Quevu-Remote`.

**A stream** is a WebSocket with the subprotocol `quevu-remote`, in
binary messages:

```
caller:    "QVR1" 'H' | key number, 4 bytes | 32 bytes at random
acceptor:  "QVR1" 'S' | 32 bytes at random          (or "QVR1" 'N' | a reason, and that is all)
```

and from then on every message is sealed, each way with its own key:
`HKDF(shared key, the caller's 32 bytes followed by the acceptor's,
"quevu-remote stream up")` for what the caller sends and `"quevu-remote
stream down"` for what it receives. The nonce of a message is its number
in that direction, from zero, in the last 8 of its 12 bytes. Inside, the
first byte says what it is:

| | |
|---|---|
| `'T'` + length of the path, 2 bytes + the path + the token | The caller's first message |
| `'K'` | The acceptor's first message: accepted |
| `'N'` + a reason | Or refused, and that is all |
| `'D'` + up to 32768 bytes | A piece of the stream |
| `'E'` | The end, followed by the close of the WebSocket |

Both ends send a ping of the WebSocket every twenty seconds and answer
the pings they get.

## State

| System | State |
|---|---|
| Windows | Tested, with the race detector |
| Linux | Tested, with the race detector |
| macOS | Not tried |
| Android | Tested: as a program on Android 8 and 16 (x86_64 emulators), and inside an app on Android 16 (an arm64 phone) |

The WebSocket is written for this package alone, so its tests try it
against others: the client of Node, when there is a `node` at hand, and
any server that echoes binary messages, when `QREMOTE_WS_ECHO` says where
one is. `quevu-wire` and `quevu-forward` have been run over it as they
are published.

Not done: a caller behind a proxy that needs `CONNECT` can make calls
(the transport underneath is the one of `net/http`) but cannot open
streams.

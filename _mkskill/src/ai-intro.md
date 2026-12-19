---
mkskill:
  pos: 5
  in: ai*
---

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

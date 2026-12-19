---
mkskill:
  pos: 10
  in: readme
---

# quevu-remote

A secure channel between two machines, in Go: calls and streams that
travel inside HTTPS and, inside that, sealed again with a key that only
the two machines have.

It is the road between machines for [quevu](https://github.com/pablo-botella/quevu):
the panel of a program seen and operated from somewhere else
(`quevu-wire`), and logs sent to be kept (`quevu-forward`). Both go on top
of it as they are. It knows nothing of what travels, so it serves just as
well for anything else that speaks HTTP or needs a connection.

> **New, and read by nobody but its author.** It is built from the
> standard pieces of Go (HKDF-SHA256, AES-256-GCM, TLS) and it is tested,
> but nobody else has gone over it yet. See "What it protects, and what it
> does not".

Where it accepts:

```go
keys, _ := qremote.NewKeyring(key)       // the shared keys, handed over by hand
grants, _ := qremote.NewGrants(grant)    // who may call, and what each may do
acceptor := &qremote.Acceptor{Keys: keys, Grants: grants}

srv := &qremote.Server{Addr: ":8443", Cert: "cert.pem", Key: "key.pem"}
srv.Handle("/logs/in", acceptor.Handler(receiver, qremote.SendLogs)) // calls
panel := acceptor.Listen(qremote.View)                               // streams
srv.Handle("/panel", panel)
go srv.ListenAndServe()

conn, err := panel.Accept() // a net.Conn, once it is known who calls
```

Where it calls:

```go
caller := &qremote.Caller{Keys: keys, Token: token}

client := caller.Client() // an http.Client whose requests travel sealed
resp, err := client.Post("https://www.example.com:8443/logs/in", "application/json", body)

conn, err := caller.Dial(ctx, "https://www.example.com:8443/panel") // a net.Conn
```

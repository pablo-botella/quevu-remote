---
mkskill:
  pos: 50
  in: readme
---

## Install

```
go get github.com/pablo-botella/quevu-remote
```

The package is `qremote`. It needs Go 1.26 and nothing else: no module
but the standard library, and no cgo.

The command that makes keys and tokens:

```
go install github.com/pablo-botella/quevu-remote/cmd/quevu-remote@latest
```

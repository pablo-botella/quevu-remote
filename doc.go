// Package qremote is a secure channel between two machines.
//
// One side accepts and the other calls. Both have the same shared keys,
// handed over by hand, and whoever calls has a token that says who it is
// and what it may do. What travels goes inside HTTPS and, inside that,
// sealed again with a key of the two machines alone: whoever is in the
// middle, a proxy or a tunnel that opens the HTTPS, sees nothing and can
// change nothing.
//
// There are two ways to use it, over the same keys and tokens:
//
//   - A call: an HTTP request and its response. The side that calls uses
//     an http.Client whose Transport is Caller.Transport; the side that
//     accepts wraps its http.Handler with Acceptor.Handler. Neither the
//     client nor the handler knows the request travelled sealed.
//
//   - A stream: a net.Conn that stays open. The side that calls uses
//     Caller.Dial; the side that accepts puts the Listener of
//     Acceptor.Listen at an address and waits in its Accept.
//
// The package knows nothing of what travels: it is for quevu (the panel
// of a program seen from another machine, logs sent to be kept) and for
// anything else that speaks HTTP or needs a connection.
package qremote

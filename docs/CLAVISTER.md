# Clavister OneConnect notes

What the client has to cope with from a OneConnect gateway, and why the code is shaped the way it is.

## OneConnect is OpenConnect underneath

Clavister's own knowledge base describes OneConnect as "OpenConnect based". The OneConnect interface in cOS Core speaks the AnyConnect protocol, so any OpenConnect-compatible client works; there is no Clavister-specific handshake. Clavister publishes no Linux client — their documented Linux path is plain `openconnect` on the command line.

Two details from their documentation: `anyconnect` (openconnect's default) is the correct protocol, and the name you connect to must match the CN or a SAN on the interface's certificate.

## The Host Name trap

The OneConnect interface has an optional field:

```
Host Name:  [ vpn.example.com ]
            (Optional) Limit server to only respond to matching hostname from client.
```

When set, the gateway compares the HTTP `Host:` header against that value and refuses anything else. Connect by IP and you get:

```
Connected to HTTPS on 203.0.113.10 with ciphersuite (TLS1.3)-...
Got inappropriate HTTP CONNECT response: HTTP/1.1 500 Internal Server Error
Creating SSL connection failed
```

Two things make this hard to diagnose:

1. **It fails after authentication succeeds.** TLS completes, the login is accepted, a session cookie is issued — only then is the tunnel CONNECT rejected. It looks like a tunnel problem, not an addressing one.
2. **The error is a bare 500.** No body, no mention of hostnames.

This is why `SessionOptions::gateway` is documented as an FQDN — the whole failure mode disappears if you never hand the library an address.

## Why KDE's NetworkManager applet cannot connect

The same bug seen from the other end.

`nm-openconnect-service` invokes openconnect with a resolved **IP** as the gateway argument, which is guaranteed to fail against a gateway with Host Name set. NetworkManager-openconnect fixed this in [MR !20](https://gitlab.gnome.org/GNOME/NetworkManager-openconnect/-/merge_requests/20) by passing `--resolve $HOSTNAME:$IP $HOSTNAME:$PORT`, keeping a real hostname in the `Host:` header — but the fix never fires under KDE, because plasma-nm supplies its own auth dialog and stores the gateway using `openconnect_get_hostname()`:

```cpp
QString host(openconnect_get_hostname(d->vpninfo));
```

`get_hostname()` returns the library's *current* hostname, which openconnect rewrites when the server redirects during authentication — that is how it becomes an IP. plasma-nm then stores the IP, and the service has no hostname left for `--resolve`. The correct fix is one call: `openconnect_get_dnsname()`, the name as originally entered, immune to redirects.

## The login can take several forms

A gateway may ask for the username, the password and a second factor on one form, or on separate forms one after another, and the second factor may be a text field rather than a password field. A gateway that checks each form as it arrives can refuse at any of them.

So the client builds every prompt at runtime from the form it is given, and for password storage:

- "The password is in the first form" cannot be assumed; anything keying on form position can miss it.
- The first password-type field is taken as the password. A second factor sent as a text field is excluded by its type; the name-based exclusion in `IsStorablePassword()` covers a gateway that sends a code as a password field.
- A failed login forgets the stored password only when no later form showed that the gateway accepted it (`StoredPasswordTracker`). A rejected one-time code keeps it; a rejected password is not retried into a lockout.
- Form values are never cached across attempts: a second factor replayed from a cache would be a spent one-time code.

## DTLS can die at the rekey without the gateway noticing

A gateway can ask for an in-place DTLS rehandshake with `X-DTLS-Rekey-Method: ssl` and then answer the rehandshake it asked for with a TLS fatal alert:

```
DTLS rekey due
DTLS handshake failed: A TLS fatal alert has been received.
DTLS handshake failed: Resource temporarily unavailable, try again.   (every 72 s, forever)
```

openconnect does the only correct thing with a fatal alert, closes DTLS and sends over TLS. If the gateway keeps its half of the association, it goes on pushing return traffic into a UDP flow the client has closed. Outbound is accepted, nothing comes back, and CSTP DPD is answered on the TLS socket the whole time, so neither end declares the tunnel dead. openconnect retries the dead `X-DTLS-Session-ID` every attempt period and never escalates; only a new CONNECT hands out a session ID the gateway will answer.

The 72 s is openconnect's arithmetic: a 12 s handshake deadline plus our 60 s `dtlsAttemptPeriod`. The rekey interval belongs to the gateway, so nothing keys on it.

`DtlsWatchdog` is the workaround. When a DTLS cipher that was reported goes away for longer than a handshake could take, the client pauses the mainloop and re-enters it, which makes openconnect reconnect with the cookie it still holds: the tunnel comes back on the same interface without a new login. A second drop inside 30 minutes disables DTLS for the session instead of flapping the tunnel. `dtls: false` in the profile sidesteps the whole thing at the cost of TCP-over-TCP.

## Consequences for this client

- Always call `openconnect_set_hostname()` with the FQDN and never resolve it ourselves.
- Multi-node affinity, if ever added, must use `--resolve` semantics rather than substituting the address.
- Prompts come from the forms the gateway sends, in whatever number and order it sends them.
- DPD is not liveness. A tunnel can answer DPD indefinitely while forwarding nothing; the DTLS state is the signal that something changed.

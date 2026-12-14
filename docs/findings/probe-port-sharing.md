# Port sharing when `badwire-probe echo` binds port 0

`echo --bind <ip>:0` takes the port the system chooses for UDP, and when TCP
cannot have it, ports from 49152-65535 bound explicitly for both protocols
(§12, "How the tool behaves"). A port the system chooses is free on every
address. A port bound explicitly is not always: on Windows another program can
hold it on another address of the same machine.

## What was tested

On Windows 11 (build 26300), with Python's `socket` module over loopback, in
two processes. One process held a port on one address; the other bound the
same port on the other address, first with default options, then with
`SO_EXCLUSIVEADDRUSE` set before the bind.

| Protocol | Other process holds | Bind | Default | `SO_EXCLUSIVEADDRUSE` |
| --- | --- | --- | --- | --- |
| UDP | `0.0.0.0:P` | `127.0.0.1:P` | succeeds | succeeds |
| UDP | `127.0.0.1:P` | `0.0.0.0:P` | succeeds | fails, 10048 |
| TCP | `0.0.0.0:P` | `127.0.0.1:P` | succeeds | succeeds |
| TCP | `127.0.0.1:P` | `0.0.0.0:P` | succeeds | fails, 10048 |

## Conclusion

- With the default `--bind 127.0.0.1:0`, the echo server can share a port with
  a program listening on `0.0.0.0`. Loopback traffic to that port then reaches
  the echo server, which holds the more specific address.
- `SO_EXCLUSIVEADDRUSE` (socket2's `set_exclusive_address`, behind its `all`
  feature, needing no `unsafe` in the probe) does not prevent that case. It
  only stops a wildcard bind beside a program on a specific address, which
  `--bind 0.0.0.0:0` could meet. The probe therefore does not set it.
- Before the change that added the candidates, the TCP bind of the system's
  UDP port already had this exposure on every run. The candidates add it for
  UDP, and only when the system's port is refused for TCP.

## Open question

Should the probe also rule out the case it can rule out, a wildcard bind
beside a specific one, by setting `SO_EXCLUSIVEADDRUSE` on Windows, and should
it check for a wildcard holder before taking a candidate? Neither is done.

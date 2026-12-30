# GoPacket

This library provides packet decoding capabilities for Go.
See the [package documentation](https://pkg.go.dev/github.com/google/gopacket) for more details.

[![Build Status](https://travis-ci.org/google/gopacket.svg?branch=master)](https://travis-ci.org/google/gopacket)
[![Go Reference](https://pkg.go.dev/badge/github.com/google/gopacket.svg)](https://pkg.go.dev/github.com/google/gopacket)

Minimum Go version required is 1.5 except for pcapgo/EthernetHandle, afpacket, and bsdbpf which need at least 1.9 due to x/sys/unix dependencies.

Originally forked from the gopcap project written by Andreas
Krennmair <ak@synflood.at> (http://github.com/akrennmair/gopcap).

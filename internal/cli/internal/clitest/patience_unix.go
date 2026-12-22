//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package clitest

import "time"

// Patience bounds a wait that ends as soon as its condition holds, so a green
// run never pays it. A hosted runner has been seen 100x slower on disk than
// usual (a config test took 55 s instead of 40 ms).
const Patience = time.Minute

// CallTimeoutMS is for a call that has to succeed: the largest value a
// configuration accepts.
const CallTimeoutMS = 30000

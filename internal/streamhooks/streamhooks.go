// Package streamhooks lets this module's vector tests pin the clock samples of
// a stream verification without making them part of the public Expectation.
package streamhooks

import "time"

// Pin sets, on a *client/stream.Expectation, the clock sample of each frame
// (by frame index) and the arrival of each body byte (by offset, after the
// BOM); nil keeps the live behaviour. client/internal/stream installs it.
var Pin func(expectation any, frameNow func(index int) time.Time, arrival func(offset int) time.Time)

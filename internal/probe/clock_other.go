//go:build !windows

package probe

import "time"

func stamp() time.Time { return time.Now() }

func since(start time.Time) time.Duration { return time.Since(start) }

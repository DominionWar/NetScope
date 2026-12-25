package probe

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// time.Now advances in steps of about half a millisecond on Windows, which is coarse next to a local round trip.
var (
	kernel    = windows.NewLazySystemDLL("kernel32.dll")
	counter   = kernel.NewProc("QueryPerformanceCounter")
	frequency = func() int64 {
		var value int64
		_, _, _ = kernel.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&value)))
		return max(1, value)
	}()
)

func stamp() int64 {
	var value int64
	_, _, _ = counter.Call(uintptr(unsafe.Pointer(&value)))
	return value
}

func since(start int64) time.Duration {
	return time.Duration(float64(stamp()-start) / float64(frequency) * float64(time.Second))
}

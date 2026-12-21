//go:build !linux

package stage11telemetry

import "errors"

func Collect(string) (any, error) { return nil, errors.New("Linux telemetry unavailable") }

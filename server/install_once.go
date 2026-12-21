package server

import "sync"

// runInstallationOnce is a single-use runner for an already acquired reservation.
// A duplicate invocation waits for and returns the first result; it cannot repeat effects.
func runInstallationOnce(release func(), prepare func() error, execute func() error, preparationFailed func(error)) func() error {
	var once sync.Once
	var result error
	return func() error {
		once.Do(func() {
			defer release()
			if prepare != nil {
				result = prepare()
			}
			if result != nil {
				preparationFailed(result)
				return
			}
			result = execute()
		})
		return result
	}
}

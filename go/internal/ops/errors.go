package ops

import "fmt"

// Error carries the HTTP status and stable API error code used by the Node AppError contract.
type Error struct {
	Status  int
	Code    string
	Message string
	Details any
}

func (e *Error) Error() string { return e.Message }

func validationError(format string, args ...any) *Error {
	return &Error{Status: 400, Code: "VALIDATION_ERROR", Message: fmt.Sprintf(format, args...)}
}

func strPtr(value string) *string { return &value }

func floatPtr(value float64) *float64 { return &value }

func int64Ptr(value int64) *int64 { return &value }

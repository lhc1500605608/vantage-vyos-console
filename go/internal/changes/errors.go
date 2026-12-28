package changes

import "fmt"

// AppError is the typed API error mirroring Node's AppError(status, code, message).
// HTTP layers can map it with HTTPStatus() and ErrorCode().
type AppError struct {
	Status  int
	Code    string
	Message string
	Details any
}

func (e *AppError) Error() string { return e.Message }

// HTTPStatus reports the HTTP status code associated with the error.
func (e *AppError) HTTPStatus() int { return e.Status }

// ErrorCode reports the stable machine-readable error code.
func (e *AppError) ErrorCode() string { return e.Code }

// NewAppError builds a typed error without formatting.
func NewAppError(status int, code, message string) *AppError {
	return &AppError{Status: status, Code: code, Message: message}
}

// Errorf builds a typed error with a formatted message.
func Errorf(status int, code, format string, args ...any) *AppError {
	return &AppError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func validationError(format string, args ...any) *AppError {
	return Errorf(400, "VALIDATION_ERROR", format, args...)
}

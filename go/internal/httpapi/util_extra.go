package httpapi

import "strconv"

func int64ToString(v int64) string { return strconv.FormatInt(v, 10) }

func int64PtrToString(v *int64) string {
	if v == nil {
		return "null"
	}
	return strconv.FormatInt(*v, 10)
}

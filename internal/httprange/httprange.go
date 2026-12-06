// Package httprange strictly parses the Content-Range response header
// (RFC 9110 §14.4). Anything not exactly in the documented shape is
// rejected; a hostile server gets no benefit of the doubt.
package httprange

import (
	"errors"
	"strconv"
	"strings"
)

// ContentRange is "bytes First-Last/Total" or the unsatisfied form "bytes */Total".
type ContentRange struct {
	First, Last int64 // both -1 for the unsatisfied form
	Total       int64 // -1 when the server sent "*"
}

var errSyntax = errors.New("malformed Content-Range")

func Parse(s string) (ContentRange, error) {
	if len(s) > 128 || len(s) < 6 || !strings.EqualFold(s[:6], "bytes ") {
		return ContentRange{}, errSyntax
	}
	rangePart, totalPart, ok := strings.Cut(s[6:], "/")
	if !ok {
		return ContentRange{}, errSyntax
	}

	total := int64(-1)
	if totalPart != "*" {
		t, err := parseNum(totalPart)
		if err != nil {
			return ContentRange{}, err
		}
		total = t
	}

	if rangePart == "*" {
		if total < 0 {
			return ContentRange{}, errSyntax
		}
		return ContentRange{First: -1, Last: -1, Total: total}, nil
	}

	firstStr, lastStr, ok := strings.Cut(rangePart, "-")
	if !ok {
		return ContentRange{}, errSyntax
	}
	first, err := parseNum(firstStr)
	if err != nil {
		return ContentRange{}, err
	}
	last, err := parseNum(lastStr)
	if err != nil {
		return ContentRange{}, err
	}
	if first > last || (total >= 0 && last >= total) {
		return ContentRange{}, errors.New("Content-Range out of bounds")
	}
	return ContentRange{First: first, Last: last, Total: total}, nil
}

// parseNum accepts 1..18 ASCII digits, so the value always fits an int64
// with headroom for the +1 arithmetic callers do.
func parseNum(s string) (int64, error) {
	if len(s) == 0 || len(s) > 18 {
		return 0, errSyntax
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errSyntax
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

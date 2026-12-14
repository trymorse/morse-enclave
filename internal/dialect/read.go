package dialect

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strconv"

	"morse/backend/internal/strictjson"
)

// why: encoding/json read a string's invalid UTF-8 as U+FFFD. A coding agent's tool result holds such bytes when
// it read a binary file, and every later turn repeats them, so refusing them would end the session.
var JSONOptions = jsonv2.JoinOptions(jsontext.AllowInvalidUTF8(true), jsonv2.FormatNilSliceAsNull(true))

var ErrNotObject = errors.New("dialect: the body is not a JSON object")

type Member func(dec *jsontext.Decoder, name string) (fit bool, err error)

// why: a body that is not JSON or repeats a key keeps the error strictjson.UniqueKeys gave it before.
func ReadBody(body []byte, member Member) (fit bool, err error) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(body), JSONOptions)
	object := dec.PeekKind() == '{'
	fit, err = Object(dec, member)
	if err == nil {
		err = oneValue(dec)
	}
	if err != nil {
		if strict := strictjson.UniqueKeys(body); strict != nil {
			return false, strict
		}
		return false, err
	}
	if !object {
		return false, ErrNotObject
	}
	return fit, nil
}

var errMoreThanOne = errors.New("dialect: the body holds more than one JSON value")

func oneValue(dec *jsontext.Decoder) error {
	_, err := dec.ReadToken()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	}
	return errMoreThanOne
}

// why: encoding/json reads null into a struct as an object with no members, so null fits.
func Object(dec *jsontext.Decoder, member Member) (bool, error) {
	if kind := dec.PeekKind(); kind == 'n' {
		_, err := dec.ReadToken()
		return true, err
	} else if kind != '{' {
		return false, dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return false, err
	}
	fit := true
	for dec.PeekKind() != '}' {
		name, err := dec.ReadToken()
		if err != nil {
			return false, err
		}
		ok, err := member(dec, name.String())
		if err != nil {
			return false, err
		}
		fit = fit && ok
	}
	_, err := dec.ReadToken()
	return fit, err
}

func List(dec *jsontext.Decoder, elem func(dec *jsontext.Decoder) (fit bool, err error)) (bool, error) {
	if kind := dec.PeekKind(); kind == 'n' {
		_, err := dec.ReadToken()
		return true, err
	} else if kind != '[' {
		return false, dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return false, err
	}
	fit := true
	for dec.PeekKind() != ']' {
		ok, err := elem(dec)
		if err != nil {
			return false, err
		}
		fit = fit && ok
	}
	_, err := dec.ReadToken()
	return fit, err
}

func String(dec *jsontext.Decoder, into *string) (bool, error) {
	kind := dec.PeekKind()
	if kind != '"' && kind != 'n' {
		return false, dec.SkipValue()
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return false, err
	}
	if kind == '"' {
		*into = tok.String()
	}
	return true, nil
}

func OptionalString(dec *jsontext.Decoder, into **string) (bool, error) {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		*into = nil
		return true, err
	}
	var s string
	fit, err := String(dec, &s)
	if fit {
		*into = &s
	}
	return fit, err
}

func Bool(dec *jsontext.Decoder, into *bool) (bool, error) {
	kind := dec.PeekKind()
	if kind != 't' && kind != 'f' && kind != 'n' {
		return false, dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return false, err
	}
	if kind != 'n' {
		*into = kind == 't'
	}
	return true, nil
}

func Number(dec *jsontext.Decoder, into **float64) (bool, error) {
	kind := dec.PeekKind()
	if kind == 'n' {
		_, err := dec.ReadToken()
		*into = nil
		return true, err
	}
	if kind != '0' {
		return false, dec.SkipValue()
	}
	v, err := dec.ReadValue()
	f, bad := strconv.ParseFloat(string(v), 64)
	if err != nil || bad != nil {
		return false, err
	}
	*into = &f
	return true, nil
}

func Raw(dec *jsontext.Decoder, into *jsontext.Value) (bool, error) {
	v, err := dec.ReadValue()
	*into = bytes.Clone(v)
	return true, err
}

package privacyveil

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var scriptsWithoutSpaces = [][]*unicode.RangeTable{
	{unicode.Han, unicode.Hiragana},
	{unicode.Katakana, longVowel},
	{unicode.Hangul},
	{unicode.Thai},
	{unicode.Lao},
	{unicode.Khmer},
	{unicode.Myanmar},
}

// why: Unicode gives ー and its narrow form to no one script, and both only ever carry on a katakana word.
var longVowel = &unicode.RangeTable{R16: []unicode.Range16{{Lo: 0x30fc, Hi: 0x30fc, Stride: 1}, {Lo: 0xff70, Hi: 0xff70, Stride: 1}}}

const spacedScript = -1

func scriptWithoutSpaces(r rune) int {
	return slices.IndexFunc(scriptsWithoutSpaces, func(script []*unicode.RangeTable) bool { return unicode.In(r, script...) })
}

type edge uint8

const (
	wordEnds edge = iota
	wordMayEnd
	wordRunsOn
)

func (v *view) edgeAt(at int) edge {
	before, _ := utf8.DecodeLastRuneInString(v.text[:at])
	after, _ := utf8.DecodeRuneInString(v.text[at:])
	if !wordRune(before) || !wordRune(after) {
		return wordEnds
	}
	switch script := scriptWithoutSpaces(before); {
	case script != scriptWithoutSpaces(after):
		return wordEnds
	case script == spacedScript:
		return wordRunsOn
	}
	return wordMayEnd
}

const minLettersToldFromALongerWord = 4

func countsAsTwoLetters(r rune) bool { return unicode.Is(unicode.Han, r) || '가' <= r && r <= '힣' }

// why: the filter finds a surname alone, such as 张 in 张三, and 张 also stands in 紧张 and 一张纸, as アン does in アンケート. Hidden
// wherever its letters stand, it would take ordinary words with it, so a short detail is hidden only as it was found.
func short(detail string) bool {
	letters, spaced := 0, true
	for _, r := range detail {
		letters++
		if countsAsTwoLetters(r) {
			letters++
		}
		spaced = spaced && scriptWithoutSpaces(r) == spacedScript
	}
	return !spaced && letters < minLettersToldFromALongerWord
}

type neighbours struct{ before, after string }

func neighboursWhereWordMayEnd(text string, s Span, surface string) neighbours {
	start := s.Start + strings.Index(text[s.Start:s.End], surface)
	end := start + len(surface)
	v, n := view{text: text}, neighbours{}
	if v.edgeAt(start) == wordMayEnd {
		_, size := utf8.DecodeLastRuneInString(text[:start])
		n.before = text[start-size : start]
	}
	if v.edgeAt(end) == wordMayEnd {
		_, size := utf8.DecodeRuneInString(text[end:])
		n.after = text[end : end+size]
	}
	return n
}

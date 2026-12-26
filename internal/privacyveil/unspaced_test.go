package privacyveil

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var markedDetail = regexp.MustCompile(`<([A-Z]+) ([^>]+)>`)

func veilOfMarked(t *testing.T, marked string) (string, *Veil) {
	t.Helper()
	var text strings.Builder
	var spans []Span
	last := 0
	for _, m := range markedDetail.FindAllStringSubmatchIndex(marked, -1) {
		text.WriteString(marked[last:m[0]])
		var typ Type
		if err := typ.UnmarshalText([]byte(marked[m[2]:m[3]])); err != nil {
			t.Fatal(err)
		}
		start := text.Len()
		text.WriteString(marked[m[4]:m[5]])
		spans, last = append(spans, Span{Start: start, End: text.Len(), Type: typ}), m[1]
	}
	text.WriteString(marked[last:])
	return text.String(), New([]Segment{{Text: text.String(), Literal: true}}, [][]Span{spans})
}

func TestVeilHidesWhatTheFilterMarksInTextWithoutSpaces(t *testing.T) {
	t.Log("intent: a name, email or other detail the filter marks in Chinese, Japanese, Korean, Thai or other text without spaces is sent as a placeholder, the last check refuses the chat before that, and a reply that repeats it reads as the chat wrote it; each mark is as the production filter made it on made-up chats (the backlog's report of 私は田中太郎です)")
	for marked, sent := range map[string]string{
		"私は<NAME 田中太郎>です。":           "私は[NAME_1]です。",
		"我的邮箱是<EMAIL jane@doe.io谢谢>": "我的邮箱是[EMAIL_1]",
		"발표자는<NAME 김민준>입니다":          "발표자는[NAME_1]입니다",
		"제 친구 <NAME 박서준>이 결혼해요. <NAME 박서준>에게 축하 편지를 써 주세요.":                          "제 친구 [NAME_1]이 결혼해요. [NAME_1]에게 축하 편지를 써 주세요.",
		"<NAME 佐藤花子さん>の電話番号は<PHONE 090-1234-5678>です。":                                "[NAME_1]の電話番号は[PHONE_1]です。",
		"<NAME 山田太郎>は<DATE 1985年4月12日>生まれで、<ADDRESS 東京都渋谷区神宮前1-2-3>に住んでいます。":         "[NAME_1]は[DATE_1]生まれで、[ADDRESS_1]に住んでいます。",
		"社長の<NAME 佐藤>が砂糖を買った。":                                                       "社長の[NAME_1]が砂糖を買った。",
		"收件人<NAME 李四>地址<ADDRESS 广东省深圳市南山区科技园路1号>电话<PHONE 13987654321>":               "收件人[NAME_1]地址[ADDRESS_1]电话[PHONE_1]",
		"我爸爸叫<NAME 李强，我妈妈>叫<NAME 王芳>，我叫<NAME 李>想。我有一个理想。":                            "我爸爸叫[NAME_1]叫[NAME_2]，我叫[NAME_3]想。我有一个理想。",
		"客户姓名：<NAME 张三>，客户电话：<PHONE 13812345678>，备注：要一张发票，别夸<NAME 张>。":               "客户姓名：[NAME_1]，客户电话：[PHONE_1]，备注：要一张发票，别夸[NAME_2]。",
		"我的密码是<SECRET Passw0rd!2024>记得改":                                             "我的密码是[SECRET_1]记得改",
		"ส่งอีเมลไปที่<EMAIL somchai@example.com>ได้เลย":                             "ส่งอีเมลไปที่[EMAIL_1]ได้เลย",
		"โปรดติดต่อคุณสมชาย <NAME ใจดีที่เบอร์><PHONE 081-234-5678>ครับ":             "โปรดติดต่อคุณสมชาย [NAME_1][PHONE_1]ครับ",
		"សូមទាក់ទង<NAME John Smith>នៅទីនេះ":                                          "សូមទាក់ទង[NAME_1]នៅទីនេះ",
		"<NAME ຂ້ອຍຊື່ບຸນມີ ອີເມວຂອງຂ້ອຍແມ><EMAIL ່ນbounmy@example.com><NAME ຂອບໃຈ>": "[NAME_1][EMAIL_1][NAME_2]",
		"<NAME ကျွန်မအီးမေးလ်><EMAIL ကjane@example.com>ဖြစ်ပါတယ်":                    "[NAME_1][EMAIL_1]ဖြစ်ပါတယ်",
	} {
		text, v := veilOfMarked(t, marked)
		said{text: text, veiled: sent, details: 1}.check(t, v)
		if got := restoreAll(v.Restorer(), sent); got != text {
			t.Errorf("a reply of %q reads %q, want %q", sent, got, text)
		}
	}
}

func TestVeilLeavesAShortNameInsideOtherWords(t *testing.T) {
	t.Log("intent: a short detail, which is one Chinese character or Korean syllable or up to three letters of another script without spaces, is hidden where the filter found it and where it stands alone, and is left inside the ordinary words that share its letters, as Mark leaves mark_done alone")
	for _, c := range []struct{ found, text, sent string }{
		{"姓名：<NAME 张>三", "请给我一张纸，别紧张。", "请给我一张纸，别紧张。"},
		{"姓名：<NAME 张>三", "张三、张先生、张", "[NAME_1]三、张先生、[NAME_1]"},
		{"これは<NAME 高>さん", "高い山は高さんへ", "高い山は[NAME_1]さんへ"},
		{"医生姓<NAME 高>。", "他很高兴，提高了最高标准", "他很高兴，提高了最高标准"},
		{"<NAME アン>さんです", "アンケートとアンコールとアン", "アンケートとアンコールと[NAME_1]"},
		{"<NAME リサ>さん", "リサーチ中のリサさん", "リサーチ中の[NAME_1]さん"},
		{"<NAME エリ>ーゼ", "エリーゼはエリーとエリアへ", "[NAME_1]ーゼは[NAME_1]ーとエリアへ"},
		{"<NAME 이>씨입니다", "이것이 이씨", "이것이 [NAME_1]씨"},
		{"これは<NAME 林>さん", "森林は林さん", "森林は[NAME_1]さん"},
		{"<NAME Mark>です", "Markはmark_doneとbenchmark_marksとuser_mark_smithを書いた", "[NAME_1]はmark_doneとbenchmark_marksとuser_mark_smithを書いた"},
	} {
		_, v := veilOfMarked(t, c.found)
		if got := v.Substitute(c.text); got != c.sent {
			t.Errorf("%s: %q is sent as %q, want %q", c.found, c.text, got, c.sent)
		}
	}
}

type stretch struct{ start, end int }

func stretchesHiddenIn(t *testing.T, text, sent string, v *Veil) []stretch {
	t.Helper()
	var hidden []stretch
	at, rest := 0, sent
	for rest != "" {
		i := slices.IndexFunc(v.Entities(), func(e Entity) bool { return strings.HasPrefix(rest, e.Placeholder) })
		said, wrote := rest[:1], rest[:1]
		if i >= 0 {
			said, wrote = v.Entities()[i].Placeholder, v.Entities()[i].Value
			hidden = append(hidden, stretch{start: at, end: at + len(wrote)})
		}
		if !strings.HasPrefix(text[at:], wrote) {
			t.Fatalf("%q is sent as %q, which stands for something else from byte %d on", text, sent, at)
		}
		at, rest = at+len(wrote), rest[len(said):]
	}
	if at != len(text) {
		t.Fatalf("%q is sent as %q, which leaves out %q", text, sent, text[at:])
	}
	return hidden
}

func (s stretch) hiddenBy(hidden []stretch) bool {
	left := s.start
	for _, h := range hidden {
		sharesLettersWithALongerDetail := h.start < s.start && s.start < h.end || h.start < s.end && s.end < h.end
		if sharesLettersWithALongerDetail {
			return true
		}
		if h.start == left && h.end <= s.end {
			left = h.end
		}
	}
	return left == s.end
}

func wantMarkedHidden(t *testing.T, text string, marks []stretch) {
	t.Helper()
	spans := make([]Span, len(marks))
	for i, m := range marks {
		spans[i] = Span{Start: m.start, End: m.end, Type: []Type{Name, Secret}[i%2]}
	}
	v := New([]Segment{{Text: text, Literal: true}}, [][]Span{spans})
	sent := v.Substitute(text)
	hidden := stretchesHiddenIn(t, text, sent, v)
	for _, m := range marks {
		if !m.hiddenBy(hidden) {
			t.Fatalf("the filter marks %q in %q, which is sent as %q", text[m.start:m.end], text, sent)
		}
	}
	if !v.Holds(text) || v.Holds(sent) {
		t.Fatalf("the filter marks %v in %q: the last check refuses the chat as written: %t, want true, and as sent, %q: %t, want false", marks, text, v.Holds(text), sent, v.Holds(sent))
	}
}

func placesTheFilterCouldMark(text string) []stretch {
	var marks []stretch
	splitsAnEnglishWord := func(at int) bool { return at > 0 && at < len(text) && text[at-1] == 'a' && text[at] == 'a' }
	for start := range text {
		for end := range text + "." {
			if end > start && strings.Trim(text[start:end], "，") != "" && !splitsAnEnglishWord(start) && !splitsAnEnglishWord(end) {
				marks = append(marks, stretch{start: start, end: end})
			}
		}
	}
	return marks
}

func oneOrTwoApart(marks []stretch) [][]stretch {
	var chosen [][]stretch
	for i, first := range marks {
		chosen = append(chosen, []stretch{first})
		for _, second := range marks[i+1:] {
			if second.start >= first.end {
				chosen = append(chosen, []stretch{first, second})
			}
		}
	}
	return chosen
}

const longestShortText = 4

func TestVeilHidesEveryMarkInEveryShortText(t *testing.T) {
	t.Logf("intent: a detail the filter marks in text without spaces is replaced where it was marked, the last check refuses the chat as written and passes it as sent, for one or two marks anywhere in every text of up to %d of the letters 张三いアa，", longestShortText)
	texts, tried := []string{""}, 0
	for range longestShortText {
		var longer []string
		for _, text := range texts {
			for _, letter := range "张三いアa，" {
				longer = append(longer, text+string(letter))
			}
		}
		texts = longer
		for _, text := range texts {
			for _, marks := range oneOrTwoApart(placesTheFilterCouldMark(text)) {
				wantMarkedHidden(t, text, marks)
				tried++
			}
		}
	}
	t.Logf("%d chats tried", tried)
}

var unspacedLetters = []string{
	"张", "三", "李", "四", "高", "々", "の", "い", "さん", "ア", "ン", "ー", "ｱ", "ｰ", "김", "민", "준", "입니다", "ᄀ", "ส", "ม", "ชา", "ย", "่",
	"ບຸນ", "ມີ", "ສ", "សុ", "ខ", "ចាន់", "အောင်", "မ", "က", "Jane", "Doe", "é", "_", "4155550199", "415-555-0199",
}

var unspacedGaps = append([]string{"，", "。", " ", "\n", "7", `\u5f20`, "%E5%BC%A0", "%", `\`, "\xff", "[NAME_1]"}, escapesBefore...)

func drawUnspaced(r *rand.Rand, pieces, gapsInTwelve int) string {
	var text strings.Builder
	for range pieces {
		from := unspacedLetters
		if r.IntN(12) < gapsInTwelve {
			from = unspacedGaps
		}
		text.WriteString(from[r.IntN(len(from))])
	}
	return text.String()
}

const unspacedChats = 20000

func TestVeilNeverRefusesAnUnspacedTextItHasVeiled(t *testing.T) {
	t.Logf("intent: a chat in a script without spaces is never refused once its details are replaced, whichever pieces of it the filter marked and however another message runs their letters together, in %d seeded chats", unspacedChats)
	for seed := range uint64(unspacedChats) {
		r := rand.New(rand.NewPCG(seed, 10124))
		var text strings.Builder
		var spans []Span
		for range 1 + r.IntN(3) {
			text.WriteString(drawUnspaced(r, r.IntN(3), 4))
			start := text.Len()
			text.WriteString(drawUnspaced(r, 1+r.IntN(3), 0))
			spans = append(spans, Span{Start: start, End: text.Len(), Type: []Type{Name, Address, Secret, Phone, Email}[r.IntN(5)]})
		}
		text.WriteString(drawUnspaced(r, r.IntN(3), 4))
		v := New([]Segment{{Text: text.String(), Literal: true}}, [][]Span{spans})
		for _, chat := range []string{text.String(), drawUnspaced(r, 14, 3)} {
			if sent := v.Substitute(chat); v.Holds(sent) {
				t.Fatalf("seed %d: with %q hidden, %q is veiled as %q, which the last check refuses", seed, v.Entities(), chat, sent)
			}
		}
	}
}

package tokenizer

import (
	"context"
	"math/rand/v2"
	"strings"
	"testing"
)

func between(first, last rune) []rune {
	var set []rune
	for c := first; c <= last; c++ {
		set = append(set, c)
	}
	return set
}

func joined(sets ...[]rune) []rune {
	var all []rune
	for _, s := range sets {
		all = append(all, s...)
	}
	return all
}

func wordsOf(r *rand.Rand, letters []rune) string {
	var text strings.Builder
	word := 1 + r.IntN(40)
	for i := range 20 + r.IntN(1500) {
		if i%word == word-1 && r.IntN(2) == 0 {
			text.WriteByte(' ')
		}
		text.WriteRune(letters[r.IntN(len(letters))])
	}
	return text.String()
}

func countedAs(t *testing.T, tok interface {
	Count(ctx context.Context, text string) (int, error)
}, text string) int {
	t.Helper()
	n, err := tok.Count(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func phrasesOf(r *rand.Rand, sentences []rune) string {
	var text strings.Builder
	for range 5 + r.IntN(60) {
		from := r.IntN(len(sentences) - 4)
		text.WriteString(string(sentences[from:min(from+4+r.IntN(30), len(sentences))]))
	}
	return text.String()
}

func mustCoverUnreadTokenizers(t *testing.T, kind, text string) {
	t.Helper()
	estimate := countedAs(t, Any{}, text)
	for _, unread := range []string{"deepseek-v4", "o200k"} {
		tok, err := Load(unread)
		if err != nil {
			t.Fatal(err)
		}
		if n := countedAs(t, tok, text); n > estimate {
			t.Fatalf("%s text %.80q: estimated at %d tokens, under the %d %s counts", kind, text, estimate, n, unread)
		}
	}
}

// why: a stopped reply on a route with no tokenizer of its own is billed this estimate, and stopping must never cost
// less than the vendor's likely bill, so text made dense on purpose may not slip under it. The two tokenizers checked
// against stand for one Morse does not hold, since the estimate never reads them.
func TestTheEstimateForAnUnknownTokenizerIsNeverUnderWhatATokenizerItDoesNotReadCounts(t *testing.T) {
	lower, upper, digits := between('a', 'z'), between('A', 'Z'), between('0', '9')
	kinds := []struct {
		kind    string
		letters []rune
	}{
		{"lower case", lower},
		{"mixed case", joined(lower, upper)},
		{"base64", joined(lower, upper, digits, []rune("+/"))},
		{"rare letters", []rune("qxzjkvw")},
		{"digits", digits},
		{"symbols", []rune("!@#$%^&*()_+-=[]{}|;:,.<>?/~`")},
		{"white space", []rune(" \n\t")},
		{"line breaks", []rune("\r\n \t")},
		{"code", joined(lower, digits, []rune("(){};=.,_ \n\t"))},
		{"control", between(1, 31)},
		{"Han", between(0x4e00, 0x9fff)},
		{"rare Han", between(0x20000, 0x2a6d0)},
		{"emoji", between(0x1f300, 0x1f6ff)},
		{"Cyrillic", between(0x430, 0x44f)},
		{"Arabic", between(0x621, 0x64a)},
		{"Thai", between(0xe01, 0xe3a)},
		{"Devanagari", between(0x905, 0x939)},
		{"Amharic", between(0x1200, 0x1240)},
		{"Hangul", between(0xac00, 0xd7a3)},
	}
	r := rand.New(rand.NewPCG(20, 1))
	for _, k := range kinds {
		for range 25 {
			mustCoverUnreadTokenizers(t, k.kind, wordsOf(r, k.letters))
		}
	}
}

// why: tokenizers differ most on real words outside English, which each has learned to a different depth.
func TestTheEstimateForAnUnknownTokenizerIsNeverUnderOnSentencesInOtherScripts(t *testing.T) {
	r := rand.New(rand.NewPCG(20, 3))
	for _, l := range []struct{ language, sentences string }{
		{"Chinese", "处理程序拒绝截止时间已过的请求，并且不会说明任何订单。编辑们昨天讨论了如何把预算分配给不同的部门，然后决定下周再开会。"},
		{"Japanese", "期限を過ぎたリクエストは拒否され、注文の名前は返されません。昨日、編集者たちは予算の配分について話し合い、来週もう一度会議を開くことにしました。"},
		{"Korean", "처리기는 기한이 지난 요청을 거부하고 주문 이름을 밝히지 않습니다. 편집자들은 어제 예산을 부서별로 나누는 방법을 논의하고 다음 주에 다시 모이기로 했습니다."},
		{"Arabic", "يرفض المعالج أي طلب انتهت مهلته ولا يذكر اسم الطلبية. ناقش المحررون أمس كيفية توزيع الميزانية على الأقسام وقرروا الاجتماع مرة أخرى الأسبوع القادم."},
		{"Hebrew", "המטפל דוחה בקשה שמועדה עבר ואינו מציין שם של הזמנה. אתמול דנו העורכים כיצד לחלק את התקציב בין המחלקות והחליטו להיפגש שוב בשבוע הבא."},
		{"Hindi", "समय सीमा बीत जाने पर हैंडलर अनुरोध को अस्वीकार कर देता है और किसी आदेश का नाम नहीं बताता। संपादकों ने कल बजट के बँटवारे पर चर्चा की और अगले सप्ताह फिर मिलने का निर्णय लिया।"},
		{"Bengali", "সময়সীমা পেরিয়ে গেলে হ্যান্ডলার অনুরোধটি প্রত্যাখ্যান করে এবং কোনো অর্ডারের নাম জানায় না। সম্পাদকেরা গতকাল বাজেট ভাগ করা নিয়ে আলোচনা করেছেন।"},
		{"Russian", "Обработчик отклоняет запрос, срок которого истёк, и не называет заказ. Вчера редакторы обсудили, как распределить бюджет между отделами, и решили встретиться снова на следующей неделе."},
		{"Greek", "Ο χειριστής απορρίπτει ένα αίτημα του οποίου η προθεσμία έληξε και δεν αναφέρει καμία παραγγελία. Χθες οι συντάκτες συζήτησαν πώς θα μοιραστεί ο προϋπολογισμός."},
		{"Thai", "ตัวจัดการจะปฏิเสธคำขอที่เลยกำหนดเวลาแล้วและไม่ระบุชื่อคำสั่งซื้อ เมื่อวานนี้บรรณาธิการได้หารือเรื่องการแบ่งงบประมาณให้แต่ละแผนกและตัดสินใจประชุมกันอีกครั้งในสัปดาห์หน้า"},
		{"Vietnamese", "Trình xử lý từ chối yêu cầu đã quá hạn và không nêu tên đơn hàng nào. Hôm qua các biên tập viên đã thảo luận cách phân chia ngân sách cho các phòng ban."},
	} {
		mustCoverUnreadTokenizers(t, l.language, l.sentences)
		for range 25 {
			mustCoverUnreadTokenizers(t, l.language, phrasesOf(r, []rune(l.sentences)))
		}
	}
}

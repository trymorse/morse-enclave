package schedule

import (
	"slices"
	"strings"
	"testing"
)

func bitsOf(set uint64) []int {
	var out []int
	for n := range 64 {
		if set&(1<<n) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func TestACronReadsToTheValuesItsFieldsName(t *testing.T) {
	for _, c := range []struct {
		cron                      string
		minute                    int
		hours, doms, months, dows []int
		everyDom, everyDow        bool
	}{
		{"30 7 * * *", 30, []int{7}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"07 09 * * *", 7, []int{9}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 9-17/4 * * *", 0, []int{9, 13, 17}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 */6 * * *", 0, []int{0, 6, 12, 18}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 */7 * * *", 0, []int{0, 7, 14, 21}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 23-23 * * *", 0, []int{23}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 0-23/30 * * *", 0, []int{0}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 1,3,1 * * *", 0, []int{1, 3}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 */5,7 * * *", 0, []int{0, 5, 7, 10, 15, 20}, seq(1, 31), seq(1, 12), seq(0, 6), true, true},
		{"0 9 */1 * *", 0, []int{9}, seq(1, 31), seq(1, 12), seq(0, 6), false, true},
		{"0 9 */10 * *", 0, []int{9}, []int{1, 11, 21, 31}, seq(1, 12), seq(0, 6), false, true},
		{"0 9 1-7,15 */3 *", 0, []int{9}, []int{1, 2, 3, 4, 5, 6, 7, 15}, []int{1, 4, 7, 10}, seq(0, 6), false, true},
		{"0 9 * * 1-5", 0, []int{9}, seq(1, 31), seq(1, 12), []int{1, 2, 3, 4, 5}, true, false},
		{"0 9 * * 7", 0, []int{9}, seq(1, 31), seq(1, 12), []int{0}, true, false},
		{"0 9 * * 0,7", 0, []int{9}, seq(1, 31), seq(1, 12), []int{0}, true, false},
		{"0 9 * * 5-7", 0, []int{9}, seq(1, 31), seq(1, 12), []int{0, 5, 6}, true, false},
		{"0 9 * * */2", 0, []int{9}, seq(1, 31), seq(1, 12), []int{0, 2, 4, 6}, true, false},
		{"0 9 * * */7", 0, []int{9}, seq(1, 31), seq(1, 12), []int{0}, true, false},
		{"59 23 31 12 *", 59, []int{23}, []int{31}, []int{12}, seq(0, 6), false, true},
		{"0 9 29 2 *", 0, []int{9}, []int{29}, []int{2}, seq(0, 6), false, true},
	} {
		got, err := readCron(Custom, c.cron)
		if err != nil {
			t.Errorf("%q: %v", c.cron, err)
			continue
		}
		if got.minute != c.minute || !slices.Equal(bitsOf(got.hours), c.hours) || !slices.Equal(bitsOf(got.doms), c.doms) || !slices.Equal(bitsOf(got.months), c.months) || !slices.Equal(bitsOf(got.dows), c.dows) || got.everyDom != c.everyDom || got.everyDow != c.everyDow {
			t.Errorf("%q read as minute %d hours %v doms %v months %v dows %v, every dom %t, every dow %t", c.cron, got.minute, bitsOf(got.hours), bitsOf(got.doms), bitsOf(got.months), bitsOf(got.dows), got.everyDom, got.everyDow)
		}
	}
}

func seq(from, to int) []int {
	var out []int
	for n := from; n <= to; n++ {
		out = append(out, n)
	}
	return out
}

func TestACronAcceptsAMonthRangeAndPresetSpellings(t *testing.T) {
	for _, c := range []struct {
		kind Kind
		cron string
	}{
		{Custom, "0 9 31 3-4 *"},
		{Hourly, "05 * * * *"},
		{Weekdays, "30 6 * * 1-5"},
		{Weekly, "0 9 * * 0"},
	} {
		if _, err := readCron(c.kind, c.cron); err != nil {
			t.Errorf("%s %q: %v", c.kind, c.cron, err)
		}
	}
	long := "00 9 " + strings.Repeat("01,", 30) + "31 * *"
	if len(long) != MaxCron+1 || len(long[1:]) != MaxCron {
		t.Fatalf("the long crons are %d and %d bytes, want %d and %d", len(long), len(long[1:]), MaxCron+1, MaxCron)
	}
}

func TestACronThatNeverRunsFindsNoRunAndSaysSo(t *testing.T) {
	never := cron{minute: 0, hours: 1 << 9, doms: 1 << 30, months: 1 << 2, dows: span(0, 6, 1), everyDow: true}
	if at, ok := never.next(zone(t, "UTC"), utc(t, "2026-10-27T12:00:00Z")); ok {
		t.Errorf("a cron for 30 February ran at %s", at)
	}
}

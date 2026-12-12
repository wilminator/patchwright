package transport

import "testing"

func TestErrorText(t *testing.T) {
	const head = "#< CLIXML\r\n" + `<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">`
	for name, c := range map[string]struct{ in, want string }{
		"plain": {" Access is denied.\r\n", "Access is denied."},
		"error": {
			head + `<S S="Error">Exception from HRESULT: 0x8024500C_x000D__x000A_</S><S S="Error">At line:79 char:1_x000D__x000A_</S></Objs>`,
			"Exception from HRESULT: 0x8024500C\nAt line:79 char:1",
		},
		"escapes": {
			head + `<S S="Error">&lt;a&gt; &amp; _x00E9__xD83D__xDE00_</S></Objs>`,
			"<a> & \u00e9\U0001F600",
		},
		"progress only": {
			head + `<Obj S="progress" RefId="0"><MS><S N="Activity">Loading</S></MS></Obj></Objs>`,
			"",
		},
		"text first, cut short": {
			"before\r\n" + head + `<S S="Error">one_x000D__x000A_</S><S S="Error">tw`,
			"before\none",
		},
	} {
		if got := ErrorText([]byte(c.in)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

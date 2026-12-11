package pslint

import "testing"

// The scanner must catch what it claims to; otherwise every package's
// "scripts are PowerShell 4 compatible" test would pass vacuously.
func TestPS4ProblemsCatchesNewerSyntax(t *testing.T) {
	bad := []string{
		"class Foo { }",
		"$x = [System.Text.StringBuilder]::new()",
		"$a = $b ?? 'x'",
		"$n = $obj?.Name",
		"$v = $ok ? 'yes' : 'no'",
		"git pull && echo ok",
		"$h = $s | ConvertFrom-Json -AsHashtable",
		"Get-ComputerInfo",
	}
	for _, s := range bad {
		if len(PS4Problems(s)) == 0 {
			t.Errorf("not caught: %s", s)
		}
	}
	ok := "# a comment may mention ::new() and ?? freely\n$x = New-Object System.Text.StringBuilder\nif ($a -and $b) { 'yes' } else { 'no' }"
	if p := PS4Problems(ok); len(p) != 0 {
		t.Errorf("false positive: %v", p)
	}
}

func TestScriptProblems(t *testing.T) {
	if p := ScriptProblems("$s = @'\nx\n'@"); len(p) == 0 {
		t.Error("here-string not caught")
	}
	if p := ScriptProblems("Write-Output 'café'"); len(p) == 0 {
		t.Error("non-ASCII not caught")
	}
	if p := ScriptProblems("Write-Output 'ok'"); len(p) != 0 {
		t.Errorf("false positive: %v", p)
	}
}

package engine

import "testing"

func TestSplitRejectControlCharacters(t *testing.T) {
 for _,c:=range []rune{1,9,11,12,31,127} {
  p:="C:\\Apps\\bad"+string(c)+"name.exe"
  if validWindowsExe(p){t.Errorf("accepted control character %U",c)}
 }
 if !validWindowsExe("C:\\Program Files\\Synthetic\\browser.exe"){t.Fatal("ordinary path rejected")}
}

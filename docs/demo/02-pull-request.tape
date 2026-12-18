# A pull request adds a route without its tenant check: amber, explained, then green once fixed.
Output "./02-pull-request.gif"
Output out/02-pull-request.mp4
Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 820
Set Padding 24
Set TypingSpeed 70ms
Set Theme { "name": "tsumikai", "black": "#0D192B", "red": "#FF552F", "green": "#3FB950", "yellow": "#E3B341", "blue": "#79C0FF", "magenta": "#D2A8FF", "cyan": "#56D4DD", "white": "#FFFAF1", "brightBlack": "#6E7681", "brightRed": "#FF552F", "brightGreen": "#3FB950", "brightYellow": "#E3B341", "brightBlue": "#79C0FF", "brightMagenta": "#D2A8FF", "brightCyan": "#56D4DD", "brightWhite": "#FFFFFF", "background": "#0D192B", "foreground": "#FFFAF1", "cursor": "#FF552F", "selection": "#27364D" }

Hide
Type 'cd "$TSUMIKAI_DEMO/exports-api" && git switch -q add-download && clear'
Enter
Show

Type "# A pull request adds a download endpoint"
Enter
Sleep 2s
Type "git diff main --stat"
Enter
Sleep 4s
Type "tsumikai check --base main --junit evidence/junit.xml"
Enter
Sleep 12s
Type "# Why, and what would clear it?"
Enter
Sleep 2s
Type "tsumikai explain TSM-426E3CEB98F7 --base main --junit evidence/junit.xml | head -26"
Enter
Sleep 16s
Type "clear"
Enter
Type "# The fix: scope the lookup to the tenant and bind a test to the control"
Enter
Sleep 2s
Type "git switch -q add-download-fixed && git diff main --stat"
Enter
Sleep 4s
Type "tsumikai check --base main --junit evidence/junit.xml"
Enter
Sleep 10s

# Feature tour: impact of a change, the evidence behind each control, and the control catalogue.
Output "./03-features.gif"
Output out/03-features.mp4
Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 820
Set Padding 24
Set TypingSpeed 70ms
Set Theme { "name": "tsumikai", "black": "#0D192B", "red": "#FF552F", "green": "#3FB950", "yellow": "#E3B341", "blue": "#79C0FF", "magenta": "#D2A8FF", "cyan": "#56D4DD", "white": "#FFFAF1", "brightBlack": "#6E7681", "brightRed": "#FF552F", "brightGreen": "#3FB950", "brightYellow": "#E3B341", "brightBlue": "#79C0FF", "brightMagenta": "#D2A8FF", "brightCyan": "#56D4DD", "brightWhite": "#FFFFFF", "background": "#0D192B", "foreground": "#FFFAF1", "cursor": "#FF552F", "selection": "#27364D" }

Hide
Type 'cd "$TSUMIKAI_DEMO/exports-api" && git switch -q add-download-fixed && clear'
Enter
Show

Type "# What did this change touch, and which controls apply to it?"
Enter
Sleep 2s
Type "tsumikai impact --base main --junit evidence/junit.xml"
Enter
Sleep 14s
Type "clear"
Enter
Type "# Every route, its controls, and the tests that prove them"
Enter
Sleep 2s
Type "tsumikai coverage --full --junit evidence/junit.xml | head -30"
Enter
Sleep 14s
Type "clear"
Enter
Type "# The built-in control catalogue"
Enter
Sleep 2s
Type "tsumikai controls | head -24"
Enter
Sleep 12s

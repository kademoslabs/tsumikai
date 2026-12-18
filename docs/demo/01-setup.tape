# Setup: from nothing to a first threat-model decision.
# Run through record.sh, which builds the demo repositories and an empty virtual environment.
Output "./01-setup.gif"
Output out/01-setup.mp4
Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 820
Set Padding 24
Set TypingSpeed 70ms
Set Theme { "name": "tsumikai", "black": "#0D192B", "red": "#FF552F", "green": "#3FB950", "yellow": "#E3B341", "blue": "#79C0FF", "magenta": "#D2A8FF", "cyan": "#56D4DD", "white": "#FFFAF1", "brightBlack": "#6E7681", "brightRed": "#FF552F", "brightGreen": "#3FB950", "brightYellow": "#E3B341", "brightBlue": "#79C0FF", "brightMagenta": "#D2A8FF", "brightCyan": "#56D4DD", "brightWhite": "#FFFFFF", "background": "#0D192B", "foreground": "#FFFAF1", "cursor": "#FF552F", "selection": "#27364D" }

Hide
Type 'cd "$TSUMIKAI_DEMO/quickstart" && source "$TSUMIKAI_FRESH_VENV/bin/activate" && clear'
Enter
Show

Type "# An API that has never been threat-modelled. Install tsumikai:"
Enter
Sleep 2s
Type "pip install --quiet tsumikai && tsumikai --version"
Enter
Sleep 9s
Type "clear"
Enter
Type "# What can it read here?"
Enter
Sleep 2s
Type "tsumikai doctor"
Enter
Sleep 10s
Type "clear"
Enter
Type "# Create the model and policy files, then run the first full review"
Enter
Sleep 2s
Type "tsumikai init && git add .tsumikai"
Enter
Sleep 6s
Type "tsumikai check --full"
Enter
Sleep 15s

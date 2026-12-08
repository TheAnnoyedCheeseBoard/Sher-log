package dfir.triage;

/** The questions an investigation tries to answer. Every evidence type helps answer one or more of them. */
public enum Question {
    LOGINS("Who logged in, and from where?"),
    ACTIVITY("What did they do once inside?"),
    FILES("Which files were created, opened or stolen?"),
    PERSISTENCE("How did they stay in? (accounts, startup items, services)"),
    COVER_UP("Did they hide their tracks?"),
    SERVICE("Was a web or database service attacked?");

    public final String text;

    Question(String text) { this.text = text; }
}

package dfir.rules;

import java.util.List;
import model.Finding;
import model.LogEvent;

/** A detection rule. Input: all events sorted by time. Output: zero or more findings. */
public interface Rule {
    String name();
    List<Finding> evaluate(List<LogEvent> events);
}

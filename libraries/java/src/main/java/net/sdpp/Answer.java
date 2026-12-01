package net.sdpp;

import java.util.List;

/**
 * A DNS TXT answer with its DNSSEC classification.
 *
 * @param txt TXT strings (character-strings of each record joined)
 * @param state {@code secure}, {@code insecure} or {@code indeterminate}
 */
public record Answer(List<String> txt, String state) {
    public Answer {
        txt = List.copyOf(txt);
        if (!state.equals("secure") && !state.equals("insecure") && !state.equals("indeterminate")) {
            throw new IllegalArgumentException("state must be secure, insecure or indeterminate");
        }
    }
}
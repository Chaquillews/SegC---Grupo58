package common;

public class CommandParser {
    
    private CommandParser() {
    }
     
    public static String[] tokenize(String commandLine) {
        if (commandLine == null) {
            return new String[0];
        }

        String trimmed = commandLine.trim();
        if (trimmed.isEmpty()) {
            return new String[0];
        }

        return trimmed.split("\\s+");
    }
}

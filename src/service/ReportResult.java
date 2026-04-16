package service;

import java.nio.file.Path;

import common.ResponseCode;

public class ReportResult {
    private final ResponseCode responseCode;
    private final Path filePath;

    public ReportResult(ResponseCode responseCode, Path filePath) {
        this.responseCode = responseCode;
        this.filePath = filePath;
    }

    public ResponseCode getResponseCode() {
        return responseCode;
    }

    public Path getFilePath() {
        return filePath;
    }
}

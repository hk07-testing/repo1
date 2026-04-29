package com.sast.test;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;

/**
 * Path Traversal Vulnerabilities - CWE-22
 * Demonstrates unsafe file path handling
 */
public class PathTraversalVuln {

    private static final String UPLOAD_DIR = "/var/www/uploads/";

    // Vulnerable: Direct file path concatenation
    public byte[] readUploadedFile(String filename) throws IOException {
        File file = new File(UPLOAD_DIR + filename);
        FileInputStream fis = new FileInputStream(file);
        byte[] data = new byte[(int) file.length()];
        fis.read(data);
        fis.close();
        return data;
    }

    // Vulnerable: Path traversal with ../ sequences
    public String getFileContent(String userPath) throws IOException {
        File file = new File("/home/user/documents/" + userPath);
        java.nio.file.Files.readAllLines(file.toPath());
        return "File read successfully";
    }

    // Vulnerable: No validation on file extensions
    public void downloadFile(String fileId) throws IOException {
        String filepath = "/var/www/files/" + fileId;
        File file = new File(filepath);
        FileInputStream fis = new FileInputStream(file);
    }

    // Vulnerable: Unsafe file deletion
    public boolean deleteFile(String filePath) {
        File file = new File("/uploads/" + filePath);
        return file.delete();
    }

    // Vulnerable: Unvalidated file operations
    public String getFileInfo(String requestedFile) {
        File file = new File("/home/shared/" + requestedFile);
        return "File: " + file.getAbsolutePath() + ", Size: " + file.length();
    }
}
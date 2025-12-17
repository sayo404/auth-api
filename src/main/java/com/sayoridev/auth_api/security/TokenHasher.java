package com.sayoridev.auth_api.security;


import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class TokenHasher {

    public static String sha256(String raw) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("No se pudo hashear token", e);
        }
    }
}

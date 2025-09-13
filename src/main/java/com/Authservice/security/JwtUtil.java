package com.Authservice.security;
import io.jsonwebtoken.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import org.springframework.beans.factory.annotation.Value;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

import io.jsonwebtoken.security.Keys;

@Component
public class JwtUtil {

    private static final Logger log = LoggerFactory.getLogger(JwtUtil.class);
    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.expiration}")
    private long expiration;

    /*method of Generate JWT token*/
    public String generateToken (String userName, String role)
    {
        SecretKey key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        String token =  Jwts.builder()
                .setSubject(userName)
                .claim("role", role)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + expiration))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
        log.info("token is generated...");
        return  token;
    }

    /* method for validate token */
    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token);
            log.info("token is validate...");
            return true; // ✅ token is valid
        } catch (ExpiredJwtException e) {
            log.info("❌ Token expired: " + e.getMessage());
        } catch (UnsupportedJwtException e) {
            log.info("❌ Unsupported JWT: " + e.getMessage());
        } catch (MalformedJwtException e) {
            log.info("❌ Malformed JWT: " + e.getMessage());
        } catch (SignatureException e) {
            log.info("❌ Invalid signature: " + e.getMessage());
        } catch (IllegalArgumentException e) {
            log.info("❌ Token is null or empty: " + e.getMessage());
        }
        return false; // any exception → invalid token


    }
        //  Extract Username
        public String extractUsername(String token) {
            return Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody()
                    .getSubject();
        }
        public String extractRole(String token) {
            return Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody()
                    .get("role", String.class);
        }

    private SecretKey getSigningKey() {
        // secret must be at least 32 chars for HS256
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }
}

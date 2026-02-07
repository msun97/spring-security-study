package com.example.demo.security.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.stream.Collectors;

@Component
public class JwtTokenProvider {

    private final SecretKey secretKey = Jwts.SIG.HS512.key().build();

    private final long tokenValidityInMilliseconds = 86400000;

    public String createToken(Authentication authentication) {
        String username = authentication.getName();

        String authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        long now = System.currentTimeMillis();
        Date validity = new Date(now + tokenValidityInMilliseconds);

        return Jwts.builder()
                .subject(username)
                .claim("auth", authorities)
                .issuedAt(new Date(now))
                .expiration(validity)
                .signWith(secretKey)
                .compact();
    }

    public Authentication getAuthentication(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        String username = claims.getSubject();
        String auth = claims.get("auth", String.class);

        // authorities 파싱
        java.util.List<GrantedAuthority> authorities =
                java.util.Arrays.stream(auth.split(","))
                        .map(org.springframework.security.core.authority.SimpleGrantedAuthority::new)
                        .collect(Collectors.toList());

        return new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                username, null, authorities
        );
    }

    // 토큰 유효성 검증
    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(secretKey)  // setSigningKey → verifyWith
                    .build()
                    .parseSignedClaims(token);  // parseClaimsJws → parseSignedClaims
            return true;
        } catch (Exception e) {
            System.out.println("JWT 토큰 검증 실패: " + e.getMessage());
            return false;
        }
    }

    public String getUsernameFromToken(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();  // getBody → getPayload

        return claims.getSubject();
    }
}
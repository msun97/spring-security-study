package com.example.demo.security.token;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;

public class CustomAuthenticationToken extends AbstractAuthenticationToken {

    private final Object principal;
    private Object credentials;

    // 인증 전 토큰
    public CustomAuthenticationToken(Object principal, Object credentials) {
        super(null);
        this.principal = principal;
        this.credentials = credentials;
        setAuthenticated(false);
    }

    // 인증 후 토큰 - 권한 정보 포함
    private CustomAuthenticationToken(Object principal, Object credentials, Collection<? extends GrantedAuthority> authorities) {
        super(authorities);  // 권한 정보 전달!
        this.principal = principal;
        this.credentials = credentials;
        setAuthenticated(true);
    }

    // 정적 팩토리 메서드 수정
    public static CustomAuthenticationToken authenticated(Object principal, Collection<? extends GrantedAuthority> authorities) {
        return new CustomAuthenticationToken(principal, null, authorities);
    }

    @Override
    public Object getCredentials() {
        return this.credentials;
    }

    @Override
    public Object getPrincipal() {
        return this.principal;
    }
}
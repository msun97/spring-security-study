package com.example.demo.security.service.impl;

import com.example.demo.dto.login.ReqLoginDTO;
import com.example.demo.dto.login.ResLoginDTO;
import com.example.demo.mapper.system.SystemMapper;
import com.example.demo.security.token.CustomAuthenticationToken;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
@RequiredArgsConstructor
public class FormUserDetailService implements AuthenticationProvider {

    private final PasswordEncoder passwordEncoder;
    private final SystemMapper systemMapper;

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        CustomAuthenticationToken customAuthenticationToken = (CustomAuthenticationToken) authentication;
        String userId = String.valueOf(customAuthenticationToken.getPrincipal());

        ResLoginDTO findMember = systemMapper.findByUserId(userId)
                .orElseThrow(() -> new UsernameNotFoundException("아이디를 찾을 수 없습니다."));


        Object credentials = customAuthenticationToken.getCredentials();
        if (credentials == null) {
            throw new BadCredentialsException("비밀번호가 제공되지 않았습니다.");
        }

        String password = credentials.toString();

        boolean matches = passwordEncoder.matches(password, findMember.getPassword());

        if (!matches) {
            throw new BadCredentialsException("비밀번호가 일치 하지 않습니다.");
        }

        List<GrantedAuthority> authorities = new ArrayList<>();

        if (findMember.getAuthority() != null && !findMember.getAuthority().isEmpty()) {
            String authority = findMember.getAuthority();
            if (!authority.startsWith("ROLE_")) {
                authority = "ROLE_" + authority;
            }
            authorities.add(new SimpleGrantedAuthority(authority));
        } else {
            authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
        }

        return CustomAuthenticationToken.authenticated(findMember.getUserId(), authorities);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return CustomAuthenticationToken.class.isAssignableFrom(authentication);
    }
}

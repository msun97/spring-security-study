package com.example.demo.security.filter;

import com.example.demo.dto.login.ReqLoginDTO;
import com.example.demo.mapper.system.SystemMapper;
import com.example.demo.security.handler.RestAuthenticationFailureHandler;
import com.example.demo.security.handler.RestAuthenticationSuccessHandler;
import com.example.demo.security.jwt.JwtTokenProvider;
import com.example.demo.security.token.CustomAuthenticationToken;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.util.StringUtils;

import java.io.IOException;

public class RestAuthenticationFilter extends AbstractAuthenticationProcessingFilter {
    private ObjectMapper objectMapper = new ObjectMapper();
    private SystemMapper systemMapper;

    public RestAuthenticationFilter(SystemMapper systemMapper, AuthenticationManager authenticationManager, JwtTokenProvider jwtTokenProvider) {
        super("/api/auth/login");
        this.systemMapper = systemMapper;
        setAuthenticationManager(authenticationManager);
        setAuthenticationSuccessHandler(new RestAuthenticationSuccessHandler(jwtTokenProvider));  // ⭐ 전달
        setAuthenticationFailureHandler(new RestAuthenticationFailureHandler());

    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;

        super.doFilter(request, response, chain);
    }

    @Override
    public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response)
            throws AuthenticationException, IOException {

        System.out.println("attemptAuthentication 실행!!!");

        ReqLoginDTO reqLoginDTO = objectMapper.readValue(request.getReader(), ReqLoginDTO.class);

        if(!StringUtils.hasLength(reqLoginDTO.getUserId()) || !StringUtils.hasLength(reqLoginDTO.getPassword())) {
            throw new IllegalArgumentException("아이디와 비밀번호를 입력해주세요");
        }

        CustomAuthenticationToken token = new CustomAuthenticationToken(
                reqLoginDTO.getUserId(),
                reqLoginDTO.getPassword()
        );

        return getAuthenticationManager().authenticate(token);
    }
}

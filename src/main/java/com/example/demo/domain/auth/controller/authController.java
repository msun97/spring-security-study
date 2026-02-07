package com.example.demo.domain.auth.controller;

import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/auth")
public class authController {

    @GetMapping("/check")
    public Map<String, Object> checkAuth(Authentication authentication, HttpSession session) {
        Map<String, Object> response = new HashMap<>();

        SecurityContext context = SecurityContextHolder.getContext();

        if (authentication != null && authentication.isAuthenticated()
                && !authentication.getName().equals("anonymousUser")) {

            List<String> roles = authentication.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .map(role -> role.replace("ROLE_", ""))
                    .collect(Collectors.toList());

            response.put("authenticated", true);
            response.put("username", authentication.getName());
            response.put("roles", roles);

        } else {
            response.put("authenticated", false);
        }

        return response;
    }
}
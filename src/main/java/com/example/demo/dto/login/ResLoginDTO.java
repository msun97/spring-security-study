package com.example.demo.dto.login;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ResLoginDTO {
    private String userId;
    private String userName;
    private String password;
    private String email;
    private String authority;
}

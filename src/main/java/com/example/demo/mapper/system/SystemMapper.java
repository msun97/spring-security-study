package com.example.demo.mapper.system;
import com.example.demo.dto.login.ResLoginDTO;

import java.util.Optional;

public interface SystemMapper {
    Optional<ResLoginDTO> findByUserId(String userId);
}
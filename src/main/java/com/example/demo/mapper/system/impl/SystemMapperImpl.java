package com.example.demo.mapper.system.impl;

import com.example.demo.dto.login.ReqLoginDTO;
import com.example.demo.dto.login.ResLoginDTO;
import com.example.demo.mapper.system.SystemMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class SystemMapperImpl implements SystemMapper {

    private final JdbcTemplate jdbcTemplate;

    private final RowMapper<ResLoginDTO> rowMapper = (rs, rowNum) -> {
        return new ResLoginDTO(rs.getString("user_id"), rs.getString("user_name"), rs.getString("password"), rs.getString("email"), rs.getString("authority"));
    };

    @Override
    public Optional<ResLoginDTO> findByUserId(String userId) {
        String sql = "SELECT user_id, password, authority FROM security_study.user_info WHERE user_id=?";

        RowMapper<ResLoginDTO> rowMapper = (rs, rowNum) -> {
            ResLoginDTO dto = new ResLoginDTO();
            dto.setUserId(rs.getString("user_id"));
            dto.setPassword(rs.getString("password"));
            dto.setAuthority(rs.getString("authority"));  // 추가!
            return dto;
        };

        List<ResLoginDTO> results = jdbcTemplate.query(sql, rowMapper, userId);
        return results.isEmpty() ? Optional.empty() : Optional.of(results.get(0));
    }

}

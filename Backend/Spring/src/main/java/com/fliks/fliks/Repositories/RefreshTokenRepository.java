package com.fliks.fliks.Repositories;


import com.fliks.fliks.Entities.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Integer> {

    List<RefreshToken> findByUserId(int userId);
    Optional<RefreshToken> findByRefreshToken(String refreshToken);

    @Modifying
    @Query("UPDATE RefreshToken r SET r.isRevoked = true WHERE r.familyId = :familyId")
    void revokeAllTokensByFamilyId(@Param("familyId") UUID familyId);
}

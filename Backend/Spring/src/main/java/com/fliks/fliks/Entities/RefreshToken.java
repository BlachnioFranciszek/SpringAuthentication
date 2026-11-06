package com.fliks.fliks.Entities;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "refresh_token")
@NoArgsConstructor
public class RefreshToken {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private int id;

    @Getter
    @Column(nullable = false, name = "user_id")
    private int userId;

    @Getter
    @Column(name = "family_id", nullable = false, unique = true, updatable = false)
    private UUID familyId;

    @Getter
    @Column(unique = true, nullable = false)
    private String refreshToken;

    @Column(nullable = false)
    private Instant expiration;

    @Getter
    @Setter
    @Column(nullable = false, name = "is_revoked")
    private boolean isRevoked;

    public RefreshToken(int userId, UUID familyId, String refreshToken, Instant expiration, boolean isRevoked) {
        this.userId = userId;
        this.familyId = familyId;
        this.refreshToken = refreshToken;
        this.expiration = expiration;
        this.isRevoked = isRevoked;
    }

    public boolean isExpired() {
        return expiration.isBefore(Instant.now());
    }
}

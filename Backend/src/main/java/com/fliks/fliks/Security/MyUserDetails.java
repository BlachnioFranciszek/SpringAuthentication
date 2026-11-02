package com.fliks.fliks.Security;

import com.fliks.fliks.Entities.User;
import com.fliks.fliks.Repositories.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
@RequiredArgsConstructor
public class MyUserDetails implements UserDetailsService {

    private final UserRepository userRepository;

    /** Uses user Uuid instead of username*/
    @Override
    public UserDetails loadUserByUsername(String Uuid) throws UsernameNotFoundException {

        final User user = userRepository.findByUuid(UUID.fromString(Uuid))
                .orElseThrow(() ->
                        new UsernameNotFoundException(
                                "User with ID '" + Uuid + "' not found"
                        ));

        return org.springframework.security.core.userdetails.User//
                .withUsername(user.getUsername())//
                .password(user.getPassword())//
                .accountExpired(false)//
                .accountLocked(false)//
                .credentialsExpired(false)//
                .disabled(false)//
                .build();
    }

}

package com.Authservice.controller;

import com.Authservice.DTO.UserResponse;
import com.Authservice.entity.User;
import com.Authservice.repository.UserRepository;
import com.Authservice.security.JwtUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;


@RestController
@RequestMapping("/auth")
public class AuthController {


    private final UserRepository userRepository;
    private final JwtUtil jwtUtil;
    private final BCryptPasswordEncoder encoder;


    public AuthController(UserRepository userRepository, JwtUtil jwtUtil, BCryptPasswordEncoder encoder) {
        this.userRepository = userRepository;
        this.jwtUtil = jwtUtil;
        this.encoder = encoder;
    }

   /* @PostMapping("/register")
    public User register(@RequestBody User user) {
        user.setPassword(encoder.encode(user.getPassword()));
        return userRepository.save(user);


    }*/

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@RequestBody User user) {
        user.setPassword(encoder.encode(user.getPassword()));

        // save user to DB
        User savedUser = userRepository.save(user);
        UserResponse response = new UserResponse(
                savedUser.getId(),
                savedUser.getUserName(),
                savedUser.getRole()
        );

        return ResponseEntity.ok(response);
    }


    @PostMapping("/token")
    public ResponseEntity<UserResponse> login(@RequestBody Map<String, String> body) {
        User user = userRepository.findByUserName(body.get("userName"))
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!encoder.matches(body.get("password"), user.getPassword())) {
            throw new RuntimeException("Invalid credentials");
        }
        String token = jwtUtil.generateToken(user.getUserName(), user.getRole());
        // Add token in response header
        HttpHeaders headers = new HttpHeaders();
        headers.add("Authorization", "Bearer " + token);
        UserResponse response = new UserResponse(user.getId(), user.getUserName(), user.getRole());

        return ResponseEntity.ok()
                .headers(headers)
                .body(response);
    }


    @GetMapping("/validate/token")
    public ResponseEntity<String> validate(@RequestHeader("Authorization") String authHeader) {
        // Remove "Bearer " prefix
        String token = authHeader.replace("Bearer ", "");

        if (jwtUtil.validateToken(token.trim())) {
            return ResponseEntity.ok("Token is valid ");
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Token is invalid");
        }
    }


    @GetMapping("/hello")
    public ResponseEntity<String> hello() {
        return ResponseEntity.ok("Hello, secured world! ");
    }

    @GetMapping("/test")
    public ResponseEntity<String> hello1() {
        return ResponseEntity.ok("Hello, not secured world!");
    }


    @GetMapping("/hellovalidate")
    public ResponseEntity<String> helloValidate(@RequestHeader(value = "Authorization", required = false) String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(" Missing or invalid Authorization header. Please send: Authorization: Bearer <token>");
        }
        String token = authHeader.substring(7);
        if (!jwtUtil.validateToken(token)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(" Token is invalid or expired. Please login again.");
        }
        String username = jwtUtil.extractUsername(token);
        String role = jwtUtil.extractRole(token);
        return ResponseEntity.ok("✅ Hello " + username + "! Your role is " + role);
    }
}

package com.Authservice.DTO;

public class UserResponse {

    private Long id;
    private String userName;
    private String role;

    public UserResponse(Long id, String userName, String role) {
        this.id = id;
        this.userName = userName;
        this.role = role;
    }

    // getters
    public Long getId() { return id; }
    public String getUserName() { return userName; }
    public String getRole() { return role; }
}

package com.Authservice.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Entity
@Getter
@Setter
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;


    @Column(name = "username" , unique = true,  nullable = false)
    @JsonProperty("userName")
    private String userName;

    @Column(name = "password" , nullable = false)
    private String password;

    @Column(name = "role")
    private String role;  //// e.g. ADMIN, USER
}

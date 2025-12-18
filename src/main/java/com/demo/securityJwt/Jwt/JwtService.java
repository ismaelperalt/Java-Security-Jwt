package com.demo.securityJwt.Jwt;


import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.security.Key;
import org.springframework.beans.factory.annotation.Value;

import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.function.Function;


@Service
public class JwtService {

    @Value("${jwt.secret}")
    private String secretKey;

    @Value("${jwt.expiration}")
    private long expiration;


    public String getToken(UserDetails user) {

        return  getToken( new HashMap<>(),user);
    }

    private  String getToken(HashMap<String,Object> extraClaims, UserDetails user) {

        return Jwts
                .builder()
                .setClaims(extraClaims)
                .setSubject(user.getUsername())
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis()+expiration))
                .signWith(getKey(), SignatureAlgorithm.HS256)
                .compact();

    }

    private Key getKey() {

        byte [] keyBytes= Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String getUsernameFromToken(String token) {
        return getClaims(token,claims -> claims.getSubject());

    }

    public boolean isTokenValid(String token, UserDetails userDetails) {

        final String username= getUsernameFromToken(token);
        return (username.equals(userDetails.getUsername())&&!isTokenExpired(token));


    }


    private Claims getAllClaims(String token){
        return  Jwts.parserBuilder()
                .setSigningKey(getKey())
                .build()
                .parseClaimsJws(token)
                .getBody();

    }

    public <T> T getClaims(String token, Function<Claims,T> claimsResolver){
        final Claims claims= getAllClaims(token);
        return  claimsResolver.apply(claims);

    }

    private Date  getExpiration(String token){
        return  getClaims(token,claims -> claims.getExpiration());

    }
    private boolean isTokenExpired(String token){
        return getExpiration(token).before(new Date());
    }
}

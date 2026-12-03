package com.example.ch14_ex1.controller;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

@RestController
public class SimpleController {

    // @GetMapping("/test-callback")
    // public String callback(@RequestParam String code) {
    // return "Получен код: " + code;
    // }

    private final RestClient restClient = RestClient.create();

    @GetMapping("/test-callback")
    public String callback(@RequestParam String code) {
        String codeVerifier = "AwnEEjlyjmh5XNFhKtqulD3D2up4AemXIKyi8ohBlFPKKxJnubbortQ3DT8pClr"; // тот же, что
                                                                                                 // использовался для
                                                                                                 // challenge

        String tokenResponse = restClient.post()
                .uri("http://127.0.0.1:8080/oauth2/token")
                .headers(h -> h.setBasicAuth("client", "secret"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body("grant_type=authorization_code"
                        + "&code=" + code
                        + "&redirect_uri=http://127.0.0.1:8080/test-callback"
                        + "&code_verifier=" + codeVerifier)
                .retrieve()
                .body(String.class);

        return "Код: " + code + "<br>Токен: " + tokenResponse;
    }

}

package dev.nagumalli.tokenrefresh;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

/**
 * RFC 6749 §6 refresh_token grant. Timeouts come from {@code spring.http.client.*}
 * and must stay below {@code tokens.lease-duration}.
 */
@Component
@ConditionalOnProperty("tokens.oauth.token-url")
public class HttpOAuthClient implements OAuthClient {

    @ConfigurationProperties("tokens.oauth")
    public record Settings(String tokenUrl, String clientId, String clientSecret) {}

    record TokenPayload(@JsonProperty("access_token") String accessToken,
                        @JsonProperty("refresh_token") String refreshToken,
                        @JsonProperty("expires_in") long expiresIn) {}

    record ErrorPayload(String error, @JsonProperty("error_description") String description) {}

    private final RestClient http;
    private final Settings settings;
    private final ObjectMapper json;

    public HttpOAuthClient(RestClient.Builder builder, Settings settings, ObjectMapper json) {
        this.http = builder.build();
        this.settings = settings;
        this.json = json;
    }

    @Override
    public TokenResponse refresh(String refreshToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("refresh_token", refreshToken);
        try {
            TokenPayload p = http.post().uri(settings.tokenUrl())
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .headers(h -> h.setBasicAuth(settings.clientId(), settings.clientSecret()))
                    .body(form)
                    .retrieve()
                    .onStatus(HttpStatusCode::isError, (req, res) -> {
                        ErrorPayload err = readError(res.getBody());
                        // Only invalid_grant is permanent. 5xx, 429 and other 4xx may pass, so retry later.
                        if (res.getStatusCode().value() == 400 && "invalid_grant".equals(err.error())) {
                            throw new InvalidGrantException(err.description() == null ? "invalid_grant" : err.description());
                        }
                        throw new OAuthUnavailableException("token endpoint returned " + res.getStatusCode(), null);
                    })
                    .body(TokenPayload.class);
            return new TokenResponse(p.accessToken(), p.refreshToken(), Duration.ofSeconds(p.expiresIn()));
        } catch (ResourceAccessException e) {
            throw new OAuthUnavailableException("token endpoint unreachable", e);
        }
    }

    private ErrorPayload readError(InputStream body) {
        try {
            return json.readValue(body, ErrorPayload.class);
        } catch (IOException e) {
            return new ErrorPayload(null, null);
        }
    }
}

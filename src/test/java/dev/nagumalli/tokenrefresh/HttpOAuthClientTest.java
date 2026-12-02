package dev.nagumalli.tokenrefresh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.nagumalli.tokenrefresh.OAuthClient.InvalidGrantException;
import dev.nagumalli.tokenrefresh.OAuthClient.OAuthUnavailableException;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class HttpOAuthClientTest {

    static final String URL = "https://auth.example.com/oauth/token";

    final RestClient.Builder builder = RestClient.builder();
    final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    final HttpOAuthClient client = new HttpOAuthClient(builder,
            new HttpOAuthClient.Settings(URL, "client", "secret"), new ObjectMapper());

    @Test
    void parsesARotatedTokenPair() {
        server.expect(requestTo(URL)).andExpect(method(HttpMethod.POST))
                .andExpect(content().formDataContains(java.util.Map.of("grant_type", "refresh_token", "refresh_token", "rt-0")))
                .andRespond(withSuccess("""
                        {"access_token":"at-1","refresh_token":"rt-1","expires_in":3600,"token_type":"Bearer"}""",
                        MediaType.APPLICATION_JSON));

        assertThat(client.refresh("rt-0")).isEqualTo(new TokenResponse("at-1", "rt-1", Duration.ofHours(1)));
    }

    @Test
    void invalidGrantIsPermanent() {
        server.expect(requestTo(URL)).andRespond(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":\"invalid_grant\",\"error_description\":\"refresh token revoked\"}"));

        assertThatThrownBy(() -> client.refresh("rt-0")).isInstanceOf(InvalidGrantException.class)
                .hasMessageContaining("revoked");
    }

    @Test
    void serverErrorsAndRateLimitsAreRetryable() {
        server.expect(requestTo(URL)).andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS));

        assertThatThrownBy(() -> client.refresh("rt-0")).isInstanceOf(OAuthUnavailableException.class);
    }
}

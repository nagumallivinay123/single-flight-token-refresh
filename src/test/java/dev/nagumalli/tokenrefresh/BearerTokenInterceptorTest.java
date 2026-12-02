package dev.nagumalli.tokenrefresh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

class BearerTokenInterceptorTest {

    final TokenProvider tokens = mock(TokenProvider.class);
    final RestClient.Builder builder = RestClient.builder()
            .requestInterceptor(new BearerTokenInterceptor(tokens, "carrier-1"));
    final MockRestServiceServer api = MockRestServiceServer.bindTo(builder).build();
    final RestClient client = builder.build();

    @Test
    void retriesOnceWithAFreshTokenAfter401() {
        when(tokens.accessToken("carrier-1")).thenReturn("old");
        when(tokens.refreshAfterUnauthorized("carrier-1", "old")).thenReturn("new");
        api.expect(requestTo("/shipments/42")).andExpect(header("Authorization", "Bearer old"))
                .andRespond(withStatus(HttpStatus.UNAUTHORIZED));
        api.expect(requestTo("/shipments/42")).andExpect(header("Authorization", "Bearer new"))
                .andRespond(withSuccess("{\"status\":\"IN_TRANSIT\"}", MediaType.APPLICATION_JSON));

        String body = client.get().uri("/shipments/42").retrieve().body(String.class);

        assertThat(body).contains("IN_TRANSIT");
        api.verify();
    }

    @Test
    void doesNotLoopWhenTheFreshTokenIsAlsoRejected() {
        when(tokens.accessToken("carrier-1")).thenReturn("old");
        when(tokens.refreshAfterUnauthorized(anyString(), anyString())).thenReturn("new");
        api.expect(requestTo("/shipments/42")).andRespond(withStatus(HttpStatus.UNAUTHORIZED));
        api.expect(requestTo("/shipments/42")).andRespond(withStatus(HttpStatus.UNAUTHORIZED));

        try {
            client.get().uri("/shipments/42").retrieve().body(String.class);
        } catch (HttpClientErrorException.Unauthorized expected) {
            // the second 401 is the caller's to handle
        }

        api.verify();
        verify(tokens).refreshAfterUnauthorized("carrier-1", "old");
    }
}

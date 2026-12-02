package dev.nagumalli.tokenrefresh;

import java.io.IOException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

/**
 * Adds the connection's bearer token to outgoing calls. On a 401 it refreshes once and retries once.
 * A second 401 goes back to the caller: looping would hammer both APIs if the grant is really gone.
 */
public class BearerTokenInterceptor implements ClientHttpRequestInterceptor {

    private final TokenProvider tokens;
    private final String connectionId;

    public BearerTokenInterceptor(TokenProvider tokens, String connectionId) {
        this.tokens = tokens;
        this.connectionId = connectionId;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        String token = tokens.accessToken(connectionId);
        request.getHeaders().set(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        ClientHttpResponse response = execution.execute(request, body);
        if (response.getStatusCode() != HttpStatus.UNAUTHORIZED) {
            return response;
        }
        response.close();
        String fresh = tokens.refreshAfterUnauthorized(connectionId, token);
        request.getHeaders().set(HttpHeaders.AUTHORIZATION, "Bearer " + fresh);
        return execution.execute(request, body);
    }
}

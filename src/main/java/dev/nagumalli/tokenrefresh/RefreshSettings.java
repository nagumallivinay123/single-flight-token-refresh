package dev.nagumalli.tokenrefresh;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param leaseDuration how long a holder may take to refresh before others may take over.
 *                      Keep it above the OAuth HTTP timeout so a live holder never loses it.
 * @param refreshSkew   refresh this long before expiry, so a token never dies mid-request
 * @param waitTimeout   how long a caller waits for someone else's refresh before giving up
 */
@ConfigurationProperties("tokens")
public record RefreshSettings(Duration leaseDuration, Duration refreshSkew, Duration waitTimeout) {}

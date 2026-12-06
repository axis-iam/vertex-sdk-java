package example;

import com.chaosguide.iam.vertex.authz.PermissionDefinition;
import com.chaosguide.iam.vertex.authz.PermissionKey;
import com.chaosguide.iam.vertex.authz.PermissionResolver;
import com.chaosguide.iam.vertex.authz.RequirePerm;
import com.chaosguide.iam.vertex.context.CurrentIamUser;
import com.chaosguide.iam.vertex.context.IamContext;
import com.chaosguide.iam.vertex.context.IamCurrentUser;
import com.chaosguide.iam.vertex.jwt.IamJwtAuthenticationConverter;
import com.chaosguide.iam.vertex.machine.ClientCredentialsTokenClient;
import com.chaosguide.iam.vertex.machine.IamBearerAuthenticationEntryPoint;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class ResourceM2mConsumerTest {
    private static final AtomicInteger RESOLVER_CALLS = new AtomicInteger();

    enum Permissions implements PermissionDefinition {
        READ("read"), WRITE("write");
        private final String action;
        Permissions(String action) { this.action = action; }
        public PermissionKey key() { return new PermissionKey("orders", action); }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(ResourceRoutes.class)
    static class ResourceB {
        @Bean
        PermissionResolver permissionResolver() {
            return (application, roles) -> {
                RESOLVER_CALLS.incrementAndGet();
                throw new IllegalStateException("Machine must not resolve user roles");
            };
        }

        @Bean
        SecurityFilterChain resourceSecurity(HttpSecurity http, JwtDecoder decoder,
                                              IamJwtAuthenticationConverter converter) throws Exception {
            new IamBearerAuthenticationEntryPoint().configure(http);
            return http.csrf(csrf -> csrf.disable()).authorizeHttpRequests(routes -> routes.anyRequest().authenticated())
                    .oauth2ResourceServer(resource -> resource.jwt(jwt -> jwt.decoder(decoder).jwtAuthenticationConverter(converter))
                            .authenticationEntryPoint(new IamBearerAuthenticationEntryPoint()))
                    .build();
        }
    }

    @RestController
    static class ResourceRoutes {
        @GetMapping("/read")
        @RequirePerm(value = Permissions.class, name = "READ", allowMachine = true)
        public Map<String, Boolean> read() {
            assertThat(IamContext.currentMachine()).isPresent();
            assertThat(IamContext.currentUserOptional()).isEmpty();
            return Map.of("allowed", true);
        }

        @GetMapping("/write")
        @RequirePerm(value = Permissions.class, name = "WRITE", allowMachine = true)
        public Map<String, Boolean> write() { return Map.of("allowed", true); }

        @GetMapping("/user")
        public String user(@CurrentIamUser IamCurrentUser user) { return user.toString(); }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class CallerA {
        @Bean
        SecurityFilterChain callerSecurity(HttpSecurity http) throws Exception {
            return http.csrf(csrf -> csrf.disable()).authorizeHttpRequests(routes -> routes.anyRequest().permitAll()).build();
        }
    }

    @RestController
    static class CallerRoutes {
        private final ClientCredentialsTokenClient caller;
        private final String resource;
        CallerRoutes(ClientCredentialsTokenClient caller, String resource) { this.caller = caller; this.resource = resource; }
        @GetMapping("/call")
        public Map<String, Boolean> call() throws IOException, InterruptedException {
            var token = caller.requestToken();
            var response = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(resource + "/read"))
                    .header("Authorization", "Bearer " + token.accessToken()).GET().build(), HttpResponse.BodyHandlers.discarding());
            if (response.statusCode() != 200) throw new IllegalStateException("Resource request failed");
            return Map.of("allowed", true);
        }
    }

    @Test
    void realServerCallerAInvokesSpringResourceBUsingInstalledJars() throws Exception {
        var fixture = new ObjectMapper().readTree(Path.of(System.getenv("RESOURCE_M2M_FIXTURE")).toFile());
        String issuer = fixture.required("issuer").asText();
        JsonNode primary = fixture.required("primary");
        var caller = tokenClient(issuer, primary.required("caller"));
        String token = caller.requestToken().accessToken();
        String other = tokenClient(issuer, fixture.required("other").required("caller")).requestToken().accessToken();
        try (var resource = resource(issuer, issuer, primary)) {
            String base = origin(resource);
            try (var callerApp = new SpringApplicationBuilder(CallerA.class).properties(common())
                    .initializers(context -> context.getBeanFactory().registerSingleton("callerRoutes",
                            new CallerRoutes(caller, base))).run()) {
                assertThat(request(origin(callerApp) + "/call", null)).isEqualTo(200);
                assertThat(request(base + "/read", token)).isEqualTo(200);
                assertThat(request(base + "/write", token)).isEqualTo(403);
                assertThat(request(base + "/user", token)).isEqualTo(403);
                assertThat(request(base + "/read", null)).isEqualTo(401);
                assertThat(request(base + "/read", "invalid")).isEqualTo(401);
                assertThat(request(base + "/read", other)).isEqualTo(401);
                assertThat(request(base + "/read", null)).isEqualTo(401);
                assertThat(request(base + "/read", token)).isEqualTo(200);
            }
        }
        try (var unavailable = resource("http://localhost:1", issuer, primary)) {
            assertThat(request(origin(unavailable) + "/read", token)).isEqualTo(503);
        }
        assertThat(RESOLVER_CALLS).hasValue(0);
        assertThat(IamContext.currentMachine()).isEmpty();
    }

    private ConfigurableApplicationContext resource(String endpoint, String issuer, JsonNode primary) {
        JsonNode credentials = primary.required("resource");
        return new SpringApplicationBuilder(ResourceB.class).properties(common()).properties(Map.of(
                "iam.sdk.endpoint", endpoint, "iam.sdk.issuer", issuer,
                "iam.sdk.resource-audience", primary.required("app").required("resourceAudience").asText(),
                "iam.sdk.client-id", credentials.required("client").required("clientId").asText(),
                "iam.sdk.client-secret", credentials.required("clientSecret").asText(),
                "iam.sdk.allow-machine-tokens", true)).run();
    }

    private static Map<String, Object> common() {
        return Map.of("server.port", 0, "server.address", "localhost", "spring.main.banner-mode", "off", "logging.level.root", "ERROR");
    }

    private static String origin(ConfigurableApplicationContext context) {
        return "http://localhost:" + ((ServletWebServerApplicationContext) context).getWebServer().getPort();
    }

    private static ClientCredentialsTokenClient tokenClient(String issuer, JsonNode credentials) {
        return new ClientCredentialsTokenClient(issuer, credentials.required("client").required("clientId").asText(),
                credentials.required("clientSecret").asText(), Set.of("orders:read"));
    }

    private static int request(String address, String token) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create(address)).GET();
        if (token != null) request.header("Authorization", "Bearer " + token);
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}

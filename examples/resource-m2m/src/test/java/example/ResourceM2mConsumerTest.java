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
import com.chaosguide.iam.vertex.machine.ResourceAccessTokenAuthenticationManager;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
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
        SecurityFilterChain resourceSecurity(HttpSecurity http, ResourceAccessTokenAuthenticationManager manager) throws Exception {
            new IamBearerAuthenticationEntryPoint().configure(http);
            return http.csrf(csrf -> csrf.disable()).authorizeHttpRequests(routes -> routes.anyRequest().authenticated())
                    .oauth2ResourceServer(resource -> resource.authenticationManagerResolver(request -> manager)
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
        control(fixture, "JWT");
        control(fixture, "JWT", "--group", "other");
        try (var resource = resource(issuer, issuer, primary)) {
            String base = origin(resource);
            try (var callerApp = new SpringApplicationBuilder(CallerA.class).properties(common())
                    .initializers(context -> context.getBeanFactory().registerSingleton("callerRoutes",
                            new CallerRoutes(caller, base))).run()) {
                for (String format : List.of("JWT", "OPAQUE", "JWT")) {
                    control(fixture, format);
                    control(fixture, format, "--group", "other");
                    String token = caller.requestToken().accessToken();
                    String other = tokenClient(issuer, fixture.required("other").required("caller")).requestToken().accessToken();
                    assertThat(token.startsWith("av_at_v1_")).isEqualTo(format.equals("OPAQUE"));
                    assertThat(request(origin(callerApp) + "/call", null)).isEqualTo(200);
                    assertThat(request(base + "/read", token)).isEqualTo(200);
                    assertThat(request(base + "/write", token)).isEqualTo(403);
                    assertThat(request(base + "/user", token)).isEqualTo(403);
                    assertThat(request(base + "/read", null)).isEqualTo(401);
                    assertThat(request(base + "/read", "invalid")).isEqualTo(401);
                    assertThat(request(base + "/read", other)).isEqualTo(401);
                    assertThat(request(base + "/read", null)).isEqualTo(401);
                    assertThat(request(base + "/read", token)).isEqualTo(200);
                    if (format.equals("OPAQUE")) {
                        assertThat(request(base + "/read", "av_at_v1_" + "a".repeat(43))).isEqualTo(401);
                        control(fixture, "unlicense", "--client", "resource");
                        assertThat(request(base + "/read", token)).isEqualTo(503);
                        control(fixture, "license", "--client", "resource");
                        assertThat(request(base + "/read", token)).isEqualTo(200);
                        revoke(issuer, primary.required("caller"), token);
                        assertThat(request(base + "/read", token)).isEqualTo(401);
                        token = caller.requestToken().accessToken();
                        assertThat(request(base + "/read", token)).isEqualTo(200);
                        control(fixture, "expire");
                        assertThat(request(base + "/read", token)).isEqualTo(401);
                        token = caller.requestToken().accessToken();
                        control(fixture, "disable");
                        assertThat(request(base + "/read", token)).isEqualTo(401);
                        control(fixture, "enable");
                        assertThat(request(base + "/read", token)).isEqualTo(401);
                    }
                }
            }
        }
        String token = caller.requestToken().accessToken();
        try (var unavailable = resource("http://localhost:1", issuer, primary)) {
            assertThat(request(origin(unavailable) + "/read", token)).isEqualTo(503);
            control(fixture, "OPAQUE");
            assertThat(request(origin(unavailable) + "/read", caller.requestToken().accessToken())).isEqualTo(503);
        } finally {
            control(fixture, "JWT");
        }
        assertThat(RESOLVER_CALLS).hasValue(0);
        assertThat(IamContext.currentMachine()).isEmpty();
    }

    private ConfigurableApplicationContext resource(String endpoint, String issuer, JsonNode primary) {
        JsonNode credentials = primary.required("resource");
        return new SpringApplicationBuilder(ResourceB.class).properties(common()).properties(Map.ofEntries(
                Map.entry("iam.sdk.accepted-token-formats", "JWT,OPAQUE"),
                Map.entry("iam.sdk.introspection-endpoint", endpoint + "/oauth2/introspect"),
                Map.entry("iam.sdk.introspection-client-id", credentials.required("client").required("clientId").asText()),
                Map.entry("iam.sdk.introspection-client-secret", credentials.required("clientSecret").asText()),
                Map.entry("iam.sdk.endpoint", endpoint), Map.entry("iam.sdk.issuer", issuer),
                Map.entry("iam.sdk.resource-audience", primary.required("app").required("resourceAudience").asText()),
                Map.entry("iam.sdk.client-id", credentials.required("client").required("clientId").asText()),
                Map.entry("iam.sdk.client-secret", credentials.required("clientSecret").asText()),
                Map.entry("iam.sdk.allow-machine-tokens", true))).run();
    }

    private static void control(JsonNode fixture, String operation, String... arguments) throws Exception {
        var command = new ArrayList<String>();
        command.add(fixture.required("controlPython").asText());
        command.add(fixture.required("controlScript").asText());
        command.add("control");
        command.add(operation);
        command.addAll(List.of(arguments));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertThat(process.waitFor()).isZero();
    }

    private static void revoke(String issuer, JsonNode client, String token) throws Exception {
        String credential = client.required("client").required("clientId").asText() + ":" + client.required("clientSecret").asText();
        var request = HttpRequest.newBuilder(URI.create(issuer + "/oauth2/revoke"))
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(credential.getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("token=" + token)).build();
        assertThat(HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(200);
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

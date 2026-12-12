/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.function.Function;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.LessonResourceScanner;
import org.owasp.webgoat.container.WebSecurityConfig;
import org.owasp.webgoat.container.events.ShellEvents;
import org.owasp.webgoat.container.i18n.PluginMessages;
import org.owasp.webgoat.container.mailbox.MailboxRepository;
import org.owasp.webgoat.container.session.Course;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Negative security tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Unlike {@link AdminControllerTest}, these tests load the real {@link WebSecurityConfig} filter
 * chain and the real {@link UserService}, so each test fails if the control it checks is removed.
 *
 * <ul>
 *   <li>Authentication: an anonymous request is rejected.
 *   <li>Authorization: a user without {@code WEBGOAT_ADMIN} is rejected.
 *   <li>Input validation: a malformed or unknown username does not create or change any account.
 *   <li>Error handling: an internal failure does not leak details in the response.
 * </ul>
 */
@WebMvcTest(AdminController.class)
@Import({WebSecurityConfig.class, AdminResetPasswordSecurityTest.RealUserServiceConfig.class})
class AdminResetPasswordSecurityTest {

  private static final String RESET = "/service/admin/users/{username}/reset-password";

  @TestConfiguration
  static class RealUserServiceConfig {
    @Bean
    UserService userService(
        UserRepository userRepository,
        UserProgressRepository userProgressRepository,
        MailboxRepository mailboxRepository) {
      Function<String, Flyway> noFlyway = schema -> null;
      return new UserService(
          userRepository,
          userProgressRepository,
          new JdbcTemplate(),
          noFlyway,
          List.of(),
          mailboxRepository);
    }
  }

  @Autowired private MockMvc mockMvc;

  @MockitoBean private UserRepository userRepository;
  @MockitoBean private UserProgressRepository userProgressRepository;
  @MockitoBean private MailboxRepository mailboxRepository;
  @MockitoBean private Course course;
  @MockitoBean private PluginMessages pluginMessages;
  @MockitoBean private ShellEvents shellEvents;
  @MockitoBean private LessonResourceScanner lessonResourceScanner;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  @Test
  @DisplayName("Authentication: an anonymous request cannot reset a password")
  void anonymousRequestIsRejected() throws Exception {
    // x-requested-with makes AjaxAuthenticationEntryPoint answer 401 instead of redirecting
    mockMvc
        .perform(post(RESET, "webgoat-user").header("x-requested-with", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    verify(userRepository, never()).save(any());
  }

  @Test
  @WithMockUser(username = "webgoat-user", authorities = WebGoatUser.ROLE_USER)
  @DisplayName("Authorization: a regular user cannot reset another user's password")
  void regularUserIsForbidden() throws Exception {
    mockMvc.perform(post(RESET, "webgoat-admin")).andExpect(status().isForbidden());

    verify(userRepository, never()).save(any());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<script>alert(1)</script>",
        "..%2F..%2Fetc%2Fpasswd",
        "no-such-user",
        "a-very-long-username-that-is-way-beyond-the-forty-five-character-limit"
      })
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  @DisplayName("Input validation: a malformed or unknown username creates nothing and leaks nothing")
  void invalidUsernameIsRejected(String username) throws Exception {
    when(userRepository.findByUsername(any())).thenReturn(null);

    mockMvc
        .perform(post(RESET, username))
        // 404 when the user does not exist, 400 when the HTTP firewall rejects the encoded path
        .andExpect(status().is4xxClientError())
        .andExpect(content().string(not(containsString("temporaryPassword"))));

    verify(userRepository, never()).save(any());
  }

  @Test
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  @DisplayName("Error handling: an internal failure does not expose its details")
  void internalErrorDoesNotLeakDetails() throws Exception {
    when(userRepository.findByUsername("webgoat-user"))
        .thenThrow(new IllegalStateException("jdbc:hsqldb:mem:secret-connection-string"));

    mockMvc
        .perform(post(RESET, "webgoat-user"))
        .andExpect(status().is4xxClientError())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("secret-connection-string"))))
        .andExpect(content().string(not(containsString("at org.owasp"))));
  }
}

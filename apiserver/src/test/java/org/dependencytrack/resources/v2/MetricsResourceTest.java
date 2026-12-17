/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.resources.v2;

import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.metrics.ProjectMetrics;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ProjectCollectionLogic;
import org.dependencytrack.persistence.jdbi.MetricsTestDao;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.model.ConfigPropertyConstants.MAINTENANCE_METRICS_RETENTION_DAYS;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigProperty;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;

class MetricsResourceTest extends ResourceTest {

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(new ResourceConfig());

    private final LocalDate today = LocalDate.now(ZoneOffset.UTC);
    private final Instant now = Instant.now();

    @BeforeEach
    void beforeEach() {
        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            dao.createMetricsPartitionsForDate("PROJECTMETRICS", today);
            dao.createMetricsPartitionsForDate("PROJECTMETRICS", today.minusDays(1));
            dao.createMetricsPartitionsForDate("PROJECTMETRICS", today.minusDays(2));
        });
    }

    @Test
    void getPortfolioMetricsShouldReturnZeroFilledDailyItemsWithoutFilters() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var projectA = new Project();
        projectA.setName("acme-app-a");
        qm.persist(projectA);

        final var projectB = new Project();
        projectB.setName("acme-app-b");
        qm.persist(projectB);

        final var inactiveProject = new Project();
        inactiveProject.setName("acme-app-inactive");
        inactiveProject.setInactiveSince(new Date());
        qm.persist(inactiveProject);

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);

            final var projectAMetrics = new ProjectMetrics();
            projectAMetrics.setProjectId(projectA.getId());
            projectAMetrics.setComponents(1);
            projectAMetrics.setVulnerableComponents(1);
            projectAMetrics.setCritical(1);
            projectAMetrics.setHigh(2);
            projectAMetrics.setMedium(3);
            projectAMetrics.setLow(4);
            projectAMetrics.setUnassigned(5);
            projectAMetrics.setVulnerabilities(15);
            projectAMetrics.setKev(1);
            projectAMetrics.setSuppressed(6);
            projectAMetrics.setInheritedRiskScore(1.5);
            projectAMetrics.setFindingsTotal(7);
            projectAMetrics.setFindingsAudited(3);
            projectAMetrics.setFindingsUnaudited(4);
            projectAMetrics.setPolicyViolationsFail(1);
            projectAMetrics.setPolicyViolationsWarn(2);
            projectAMetrics.setPolicyViolationsInfo(3);
            projectAMetrics.setPolicyViolationsTotal(6);
            projectAMetrics.setPolicyViolationsAudited(2);
            projectAMetrics.setPolicyViolationsUnaudited(4);
            projectAMetrics.setPolicyViolationsSecurityTotal(3);
            projectAMetrics.setPolicyViolationsSecurityAudited(1);
            projectAMetrics.setPolicyViolationsSecurityUnaudited(2);
            projectAMetrics.setPolicyViolationsLicenseTotal(2);
            projectAMetrics.setPolicyViolationsLicenseAudited(1);
            projectAMetrics.setPolicyViolationsLicenseUnaudited(1);
            projectAMetrics.setPolicyViolationsOperationalTotal(1);
            projectAMetrics.setPolicyViolationsOperationalAudited(0);
            projectAMetrics.setPolicyViolationsOperationalUnaudited(1);
            projectAMetrics.setFirstOccurrence(Date.from(now.minus(1, ChronoUnit.DAYS)));
            projectAMetrics.setLastOccurrence(projectAMetrics.getFirstOccurrence());
            dao.createProjectMetrics(projectAMetrics);

            // No metrics for project A today. Yesterday's carry over.
            createProjectMetrics(dao, projectB, 2, now);
            createProjectMetrics(dao, inactiveProject, 100, now);

            handle.useTransaction(tx -> tx.attach(MetricsDao.class).refreshGlobalPortfolioMetrics());
        });

        final Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 3)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);
        assertThatJson(body).inPath("$.items").isArray().hasSize(3);
        assertThatJson(body)
                .inPath("$.items[0]")
                .isObject()
                .containsEntry("date", startOfDayMillis(today.minusDays(2)))
                .containsEntry("projects", 0)
                .containsEntry("components", 0);
        assertThatJson(body)
                .inPath("$.items[1]")
                .isEqualTo(/* language=JSON */ """
                {
                  "date": %d,
                  "projects": 1,
                  "vulnerable_projects": 1,
                  "components": 1,
                  "vulnerable_components": 1,
                  "critical": 1,
                  "high": 2,
                  "medium": 3,
                  "low": 4,
                  "unassigned": 5,
                  "vulnerabilities": 15,
                  "kev": 1,
                  "suppressed": 6,
                  "inherited_risk_score": 1.5,
                  "findings_total": 7,
                  "findings_audited": 3,
                  "findings_unaudited": 4,
                  "policy_violations_fail": 1,
                  "policy_violations_warn": 2,
                  "policy_violations_info": 3,
                  "policy_violations_total": 6,
                  "policy_violations_audited": 2,
                  "policy_violations_unaudited": 4,
                  "policy_violations_security_total": 3,
                  "policy_violations_security_audited": 1,
                  "policy_violations_security_unaudited": 2,
                  "policy_violations_license_total": 2,
                  "policy_violations_license_audited": 1,
                  "policy_violations_license_unaudited": 1,
                  "policy_violations_operational_total": 1,
                  "policy_violations_operational_audited": 0,
                  "policy_violations_operational_unaudited": 1
                }
                """.formatted(startOfDayMillis(today.minusDays(1))));
        assertThatJson(body)
                .inPath("$.items[2]")
                .isObject()
                .containsEntry("date", startOfDayMillis(today))
                .containsEntry("projects", 2)
                .containsEntry("components", 3);
    }

    @Test
    void getPortfolioMetricsShouldDefaultToThirtyDays() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final Response response = jersey.target("/metrics/portfolio")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].date")
                .isArray()
                .hasSize(30)
                .startsWith(startOfDayMillis(today.minusDays(29)))
                .endsWith(startOfDayMillis(today));
    }

    @Test
    void getPortfolioMetricsShouldCapDaysAtRetentionPeriod() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();
        createConfigProperty(MAINTENANCE_METRICS_RETENTION_DAYS, "2");

        final Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 5)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].date")
                .isArray()
                .containsExactly(startOfDayMillis(today.minusDays(1)), startOfDayMillis(today));
    }

    @Test
    void getPortfolioMetricsShouldNarrowToProjectsHavingAllTags() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var prodTeamAProject = new Project();
        prodTeamAProject.setName("prod-team-a-app");
        qm.persist(prodTeamAProject);
        qm.bind(prodTeamAProject, List.of(qm.createTag("cluster:prod"), qm.createTag("team:a")));

        final var prodProject = new Project();
        prodProject.setName("prod-app");
        qm.persist(prodProject);
        qm.bind(prodProject, List.of(qm.getTagByName("cluster:prod")));

        final var stagingProject = new Project();
        stagingProject.setName("staging-app");
        qm.persist(stagingProject);
        qm.bind(stagingProject, List.of(qm.createTag("cluster:staging")));

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            createProjectMetrics(dao, prodTeamAProject, 1, now);
            createProjectMetrics(dao, prodProject, 2, now);
            createProjectMetrics(dao, stagingProject, 4, now);
            // The global view is deliberately left stale, so a filtered request
            // that wrongly reads from it would report no projects.
        });

        Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("tags_all", "CLUSTER:PROD")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0]")
                .isObject()
                .containsEntry("projects", 2)
                .containsEntry("components", 3);

        response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("tags_all", "cluster:prod", "team:a")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(1);

        response = jersey.target("/metrics/portfolio")
                .queryParam("days", 2)
                .queryParam("tags_all", "does-not-exist")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].projects")
                .isArray()
                .containsExactly(0, 0);
    }

    @Test
    void getPortfolioMetricsShouldNarrowToProjectsInAnyTeam() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var teamProject = new Project();
        teamProject.setName("team-app");
        teamProject.addAccessTeam(team);
        qm.persist(teamProject);

        final var otherTeamProject = new Project();
        otherTeamProject.setName("other-team-app");
        otherTeamProject.addAccessTeam(qm.createTeam("Other Team"));
        qm.persist(otherTeamProject);

        final var noTeamProject = new Project();
        noTeamProject.setName("no-team-app");
        qm.persist(noTeamProject);

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            createProjectMetrics(dao, teamProject, 1, now);
            createProjectMetrics(dao, otherTeamProject, 2, now);
            createProjectMetrics(dao, noTeamProject, 4, now);
        });

        Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("teams_any", "test users")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(1);

        response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("teams_any", "Test Users", "OTHER TEAM")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(3);
    }

    @Test
    void getPortfolioMetricsShouldNarrowByLatestFlag() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var latestProject = new Project();
        latestProject.setName("acme-app");
        latestProject.setVersion("2.0");
        latestProject.setIsLatest(true);
        qm.persist(latestProject);

        final var oldProject = new Project();
        oldProject.setName("acme-app");
        oldProject.setVersion("1.0");
        oldProject.setIsLatest(false);
        qm.persist(oldProject);

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            createProjectMetrics(dao, latestProject, 1, now);
            createProjectMetrics(dao, oldProject, 2, now);
        });

        Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("is_latest", true)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(1);

        response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("is_latest", false)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(2);
    }

    @Test
    void getPortfolioMetricsShouldNarrowToIntersectionOfAllFilters() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var matchingProject = new Project();
        matchingProject.setName("matching-app");
        matchingProject.setIsLatest(true);
        matchingProject.addAccessTeam(team);
        qm.persist(matchingProject);
        qm.bind(matchingProject, List.of(qm.createTag("cluster:prod")));

        final var notLatestProject = new Project();
        notLatestProject.setName("not-latest-app");
        notLatestProject.setIsLatest(false);
        notLatestProject.addAccessTeam(team);
        qm.persist(notLatestProject);
        qm.bind(notLatestProject, List.of(qm.getTagByName("cluster:prod")));

        final var untaggedProject = new Project();
        untaggedProject.setName("untagged-app");
        untaggedProject.setIsLatest(true);
        untaggedProject.addAccessTeam(team);
        qm.persist(untaggedProject);

        final var noTeamProject = new Project();
        noTeamProject.setName("no-team-app");
        noTeamProject.setIsLatest(true);
        qm.persist(noTeamProject);
        qm.bind(noTeamProject, List.of(qm.getTagByName("cluster:prod")));

        final var inactiveProject = new Project();
        inactiveProject.setName("inactive-app");
        inactiveProject.setIsLatest(true);
        inactiveProject.setInactiveSince(new Date());
        inactiveProject.addAccessTeam(team);
        qm.persist(inactiveProject);
        qm.bind(inactiveProject, List.of(qm.getTagByName("cluster:prod")));

        final var collectionProject = new Project();
        collectionProject.setName("collection-app");
        collectionProject.setIsLatest(true);
        collectionProject.setCollectionLogic(ProjectCollectionLogic.AGGREGATE_DIRECT_CHILDREN);
        collectionProject.addAccessTeam(team);
        qm.persist(collectionProject);
        qm.bind(collectionProject, List.of(qm.getTagByName("cluster:prod")));

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            createProjectMetrics(dao, matchingProject, 1, now);
            createProjectMetrics(dao, notLatestProject, 2, now);
            createProjectMetrics(dao, untaggedProject, 4, now);
            createProjectMetrics(dao, noTeamProject, 8, now);
            createProjectMetrics(dao, inactiveProject, 16, now);
            createProjectMetrics(dao, collectionProject, 32, now);
        });

        final Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("tags_all", "cluster:prod")
                .queryParam("teams_any", team.getName())
                .queryParam("is_latest", true)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0]")
                .isObject()
                .containsEntry("projects", 1)
                .containsEntry("components", 1);
    }

    @Test
    void getPortfolioMetricsShouldApplyPortfolioAccessControlToFilteredProjects() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final var accessibleProject = new Project();
        accessibleProject.setName("accessible-app");
        accessibleProject.addAccessTeam(team);
        qm.persist(accessibleProject);
        qm.bind(accessibleProject, List.of(qm.createTag("cluster:prod")));

        final var inaccessibleProject = new Project();
        inaccessibleProject.setName("inaccessible-app");
        inaccessibleProject.addAccessTeam(qm.createTeam("Other Team"));
        qm.persist(inaccessibleProject);
        qm.bind(inaccessibleProject, List.of(qm.getTagByName("cluster:prod")));

        useJdbiHandle(handle -> {
            final var dao = handle.attach(MetricsTestDao.class);
            createProjectMetrics(dao, accessibleProject, 1, now);
            createProjectMetrics(dao, inaccessibleProject, 666, now);
        });

        Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("tags_all", "cluster:prod")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[0].components")
                .isEqualTo(1);

        response = jersey.target("/metrics/portfolio")
                .queryParam("days", 1)
                .queryParam("teams_any", "Other Team")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).inPath("$.items[0].projects").isEqualTo(0);
    }

    @Test
    void getPortfolioMetricsShouldReturnBadRequestWhenDaysIsNotPositive() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target("/metrics/portfolio")
                .queryParam("days", 0)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
    }

    @Test
    void getPortfolioMetricsShouldReturnBadRequestWhenTooManyTagsAreGiven() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target("/metrics/portfolio")
                .queryParam("tags_all", Collections.nCopies(101, "foo").toArray())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
    }

    @Test
    void getPortfolioMetricsShouldReturnForbiddenWithoutPermission() {
        final Response response = jersey.target("/metrics/portfolio")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(403);
    }

    private static void createProjectMetrics(MetricsTestDao dao, Project project, int components, Instant at) {
        final var metrics = new ProjectMetrics();
        metrics.setProjectId(project.getId());
        metrics.setComponents(components);
        metrics.setFirstOccurrence(Date.from(at));
        metrics.setLastOccurrence(metrics.getFirstOccurrence());
        dao.createProjectMetrics(metrics);
    }

    private static long startOfDayMillis(LocalDate date) {
        return date.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
    }
}

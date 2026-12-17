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

import alpine.server.auth.PermissionRequired;
import org.dependencytrack.api.v2.MetricsApi;
import org.dependencytrack.api.v2.model.GetPortfolioMetricsResponse;
import org.dependencytrack.api.v2.model.GetPortfolioMetricsResponseItem;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.metrics.PortfolioMetrics;
import org.dependencytrack.persistence.jdbi.ConfigPropertyDao;
import org.dependencytrack.persistence.jdbi.query.ProjectFilter;
import org.dependencytrack.resources.AbstractApiResource;

import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Objects;

import static org.dependencytrack.model.ConfigPropertyConstants.MAINTENANCE_METRICS_RETENTION_DAYS;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// @since 5.3.0
@Provider
public final class MetricsResource extends AbstractApiResource implements MetricsApi {

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response getPortfolioMetrics(
            final Integer days, final List<String> tagsAll, final List<String> teamsAny, final Boolean isLatest) {
        final var filter = new ProjectFilter(tagsAll, teamsAny, isLatest);

        final List<PortfolioMetrics> metrics = withJdbiHandle(getAlpineRequest(), handle -> {
            final int retentionDays = handle.attach(ConfigPropertyDao.class)
                    .getOptionalValue(MAINTENANCE_METRICS_RETENTION_DAYS, Integer.class)
                    .orElseGet(() -> Integer.parseInt(MAINTENANCE_METRICS_RETENTION_DAYS.getDefaultPropertyValue()));

            return handle.attach(MetricsDao.class).getPortfolioMetricsForDays(Math.min(days, retentionDays), filter);
        });

        return Response.ok(GetPortfolioMetricsResponse.builder()
                        .items(metrics.stream()
                                .map(MetricsResource::mapPortfolioMetrics)
                                .toList())
                        .build())
                .build();
    }

    private static GetPortfolioMetricsResponseItem mapPortfolioMetrics(PortfolioMetrics metrics) {
        return GetPortfolioMetricsResponseItem.builder()
                .date(toUtcStartOfDay(Objects.requireNonNull(metrics.getLastOccurrence())))
                .projects(metrics.getProjects())
                .vulnerableProjects(metrics.getVulnerableProjects())
                .components(metrics.getComponents())
                .vulnerableComponents(metrics.getVulnerableComponents())
                .critical(metrics.getCritical())
                .high(metrics.getHigh())
                .medium(metrics.getMedium())
                .low(metrics.getLow())
                .unassigned(metrics.getUnassigned())
                .vulnerabilities(metrics.getVulnerabilities())
                .kev(metrics.getKev())
                .suppressed(metrics.getSuppressed())
                .inheritedRiskScore(metrics.getInheritedRiskScore())
                .findingsTotal(metrics.getFindingsTotal())
                .findingsAudited(metrics.getFindingsAudited())
                .findingsUnaudited(metrics.getFindingsUnaudited())
                .policyViolationsFail(metrics.getPolicyViolationsFail())
                .policyViolationsWarn(metrics.getPolicyViolationsWarn())
                .policyViolationsInfo(metrics.getPolicyViolationsInfo())
                .policyViolationsTotal(metrics.getPolicyViolationsTotal())
                .policyViolationsAudited(metrics.getPolicyViolationsAudited())
                .policyViolationsUnaudited(metrics.getPolicyViolationsUnaudited())
                .policyViolationsSecurityTotal(metrics.getPolicyViolationsSecurityTotal())
                .policyViolationsSecurityAudited(metrics.getPolicyViolationsSecurityAudited())
                .policyViolationsSecurityUnaudited(metrics.getPolicyViolationsSecurityUnaudited())
                .policyViolationsLicenseTotal(metrics.getPolicyViolationsLicenseTotal())
                .policyViolationsLicenseAudited(metrics.getPolicyViolationsLicenseAudited())
                .policyViolationsLicenseUnaudited(metrics.getPolicyViolationsLicenseUnaudited())
                .policyViolationsOperationalTotal(metrics.getPolicyViolationsOperationalTotal())
                .policyViolationsOperationalAudited(metrics.getPolicyViolationsOperationalAudited())
                .policyViolationsOperationalUnaudited(metrics.getPolicyViolationsOperationalUnaudited())
                .build();
    }

    private static long toUtcStartOfDay(Date metricsDate) {
        // The query yields a UTC date as TIMESTAMP WITHOUT TIME ZONE,
        // which the JDBC driver interprets in the JVM's default time zone.
        return metricsDate
                .toInstant()
                .atZone(ZoneId.systemDefault())
                .toLocalDate()
                .atStartOfDay(ZoneOffset.UTC)
                .toInstant()
                .toEpochMilli();
    }
}

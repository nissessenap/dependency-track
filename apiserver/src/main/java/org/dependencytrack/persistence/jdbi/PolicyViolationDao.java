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
package org.dependencytrack.persistence.jdbi;

import org.dependencytrack.common.pagination.InvalidPageTokenException;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.common.pagination.Page.TotalCount;
import org.dependencytrack.common.pagination.PageTokenEncoder;
import org.dependencytrack.common.pagination.SortDirection;
import org.dependencytrack.model.Policy;
import org.dependencytrack.model.PolicyViolation;
import org.dependencytrack.model.ViolationAnalysisState;
import org.dependencytrack.persistence.jdbi.query.ListProjectPolicyViolationsQuery;
import org.dependencytrack.persistence.jdbi.query.ListProjectPolicyViolationsQuery.SortBy;
import org.jdbi.v3.core.mapper.reflect.ConstructorMapper;
import org.jdbi.v3.sqlobject.customizer.Bind;
import org.jdbi.v3.sqlobject.statement.SqlQuery;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.dependencytrack.persistence.jdbi.JdbiAttributes.ATTRIBUTE_API_PROJECT_ACL_CONDITION;
import static org.dependencytrack.util.PersistenceUtil.escapeLikePattern;

/// @since 5.3.0
@NullMarked
public interface PolicyViolationDao extends PaginationSupport {

    @SqlQuery("""
        SELECT "ID"
          FROM "POLICYVIOLATION"
         WHERE "UUID" = :violationUuid
           AND "COMPONENT_ID" = :componentId
        """)
    @Nullable
    Long getViolationId(@Bind long componentId, @Bind UUID violationUuid);

    record ListProjectPolicyViolationsRow(
            long id,
            UUID uuid,
            PolicyViolation.Type type,
            @Nullable String text,
            Instant timestamp,
            UUID componentUuid,
            @Nullable String componentGroup,
            String componentName,
            @Nullable String componentVersion,
            @Nullable String componentPurl,
            @Nullable String componentCpe,
            @Nullable String componentSwidTagId,
            @Nullable UUID licenseUuid,
            @Nullable String licenseId,
            @Nullable String licenseName,
            boolean licenseOsiApproved,
            boolean licenseFsfLibre,
            boolean licenseCustom,
            UUID policyUuid,
            String policyName,
            Policy.ViolationState policyViolationState,
            UUID conditionUuid,
            String conditionSubject,
            String conditionOperator,
            String conditionValue,
            ViolationAnalysisState analysisState,
            boolean analysisSuppressed) {}

    /// @since 5.3.0
    default Page<ListProjectPolicyViolationsRow> listProjectPolicyViolations(ListProjectPolicyViolationsQuery query) {
        final PageTokenEncoder pageTokenEncoder =
                getHandle().getConfig(PaginationConfig.class).getPageTokenEncoder();
        final var decodedPageToken =
                pageTokenEncoder.decode(query.pageToken(), ListProjectPolicyViolationsQuery.PageToken.class);

        final var whereConditions = new ArrayList<>(List.of("pv.\"PROJECT_ID\" = :projectId"));
        final var queryParams = new HashMap<String, Object>(Map.of("projectId", query.projectId()));
        if (query.suppressed() != null) {
            whereConditions.add("COALESCE(va.\"SUPPRESSED\", FALSE) = :suppressed");
            queryParams.put("suppressed", query.suppressed());
        }
        if (query.searchText() != null && !query.searchText().isBlank()) {
            whereConditions.add(/* language=SQL */ """
                    (LOWER(p."NAME") LIKE ('%' || LOWER(:searchText) || '%') ESCAPE '!' \
                    OR LOWER(c."NAME") LIKE ('%' || LOWER(:searchText) || '%') ESCAPE '!')""");
            queryParams.put("searchText", escapeLikePattern(query.searchText()));
        }

        final String fromWhereClause = /* language=SQL */ """
                  FROM "POLICYVIOLATION" AS pv
                 INNER JOIN "COMPONENT" AS c
                    ON c."ID" = pv."COMPONENT_ID"
                 INNER JOIN "POLICYCONDITION" AS pc
                    ON pc."ID" = pv."POLICYCONDITION_ID"
                 INNER JOIN "POLICY" AS p
                    ON p."ID" = pc."POLICY_ID"
                  LEFT JOIN "LICENSE" AS l
                    ON l."ID" = c."LICENSE_ID"
                  LEFT JOIN "VIOLATIONANALYSIS" AS va
                    ON va."POLICYVIOLATION_ID" = pv."ID"
                 WHERE \
                """ + String.join(" AND ", whereConditions);

        final TotalCount totalCount;
        final SortBy sortBy;
        final SortDirection sortDirection;
        if (decodedPageToken != null) {
            totalCount = decodedPageToken.totalCount();
            sortBy = decodedPageToken.sortBy() != null ? decodedPageToken.sortBy() : SortBy.TIMESTAMP;
            sortDirection =
                    decodedPageToken.sortDirection() != null ? decodedPageToken.sortDirection() : SortDirection.DESC;
            final Object lastSortValue =
                    switch (sortBy) {
                        case TIMESTAMP ->
                            decodedPageToken.lastTimestampMicros() != null
                                    ? Instant.EPOCH.plus(decodedPageToken.lastTimestampMicros(), ChronoUnit.MICROS)
                                    : null;
                        case VIOLATION_STATE -> decodedPageToken.lastViolationStateRank();
                        case TYPE, POLICY_NAME, COMPONENT_NAME -> decodedPageToken.lastText();
                    };
            if (lastSortValue == null) {
                throw new InvalidPageTokenException("Page token lacks the last value of sort field " + sortBy);
            }
            queryParams.put("lastSortValue", lastSortValue);
            queryParams.put("lastId", decodedPageToken.lastId());
        } else {
            totalCount = getBoundedTotalCountWithProjectAcl(fromWhereClause, queryParams, null, "pv.\"PROJECT_ID\"");
            sortBy = query.sortBy() != null ? query.sortBy() : SortBy.TIMESTAMP;
            sortDirection = query.sortDirection() != null
                    ? query.sortDirection()
                    : query.sortBy() != null ? SortDirection.ASC : SortDirection.DESC;
        }

        final String sortExpression =
                switch (sortBy) {
                    case TIMESTAMP -> "pv.\"TIMESTAMP\"";
                    case TYPE -> "pv.\"TYPE\"";
                    case POLICY_NAME -> "p.\"NAME\"";
                    case VIOLATION_STATE ->
                        "CASE p.\"VIOLATIONSTATE\" WHEN 'FAIL' THEN 2 WHEN 'WARN' THEN 1 ELSE 0 END";
                    case COMPONENT_NAME -> "c.\"NAME\"";
                };

        final List<ListProjectPolicyViolationsRow> rows = getHandle()
                .createQuery(/* language=InjectedFreeMarker */ """
                        <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
                        <#-- @ftlvariable name="fromWhereClause" type="String" -->
                        <#-- @ftlvariable name="sortExpression" type="String" -->
                        <#-- @ftlvariable name="sortDirection" type="String" -->
                        <#-- @ftlvariable name="keysetOperator" type="String" -->
                        <#-- @ftlvariable name="hasPageToken" type="boolean" -->
                        SELECT pv."ID" AS id
                             , pv."UUID" AS uuid
                             , pv."TYPE" AS type
                             , pv."TEXT" AS text
                             , pv."TIMESTAMP" AS timestamp
                             , c."UUID" AS component_uuid
                             , c."GROUP" AS component_group
                             , c."NAME" AS component_name
                             , c."VERSION" AS component_version
                             , c."PURL" AS component_purl
                             , c."CPE" AS component_cpe
                             , c."SWIDTAGID" AS component_swid_tag_id
                             , l."UUID" AS license_uuid
                             , l."LICENSEID" AS license_id
                             , l."NAME" AS license_name
                             , COALESCE(l."ISOSIAPPROVED", FALSE) AS license_osi_approved
                             , COALESCE(l."FSFLIBRE", FALSE) AS license_fsf_libre
                             , COALESCE(l."ISCUSTOMLICENSE", FALSE) AS license_custom
                             , p."UUID" AS policy_uuid
                             , p."NAME" AS policy_name
                             , p."VIOLATIONSTATE" AS policy_violation_state
                             , pc."UUID" AS condition_uuid
                             , pc."SUBJECT" AS condition_subject
                             , pc."OPERATOR" AS condition_operator
                             , pc."VALUE" AS condition_value
                             , COALESCE(va."STATE", 'NOT_SET') AS analysis_state
                             , COALESCE(va."SUPPRESSED", FALSE) AS analysis_suppressed
                          ${fromWhereClause}
                           AND ${apiProjectAclCondition}
                        <#if hasPageToken>
                           AND (${sortExpression}, pv."ID") ${keysetOperator} (:lastSortValue, :lastId)
                        </#if>
                         ORDER BY ${sortExpression} ${sortDirection}
                                , pv."ID" ${sortDirection}
                         LIMIT :limit
                        """)
                .addCustomizer(new DefineApiProjectAclCondition.StatementCustomizer(
                        ATTRIBUTE_API_PROJECT_ACL_CONDITION, "pv.\"PROJECT_ID\""))
                .bindMap(queryParams)
                .bind("limit", query.limit() + 1)
                .define("fromWhereClause", fromWhereClause)
                .define("sortExpression", sortExpression)
                .define("sortDirection", sortDirection.name())
                .define("keysetOperator", sortDirection == SortDirection.ASC ? ">" : "<")
                .define("hasPageToken", decodedPageToken != null)
                .map(ConstructorMapper.of(ListProjectPolicyViolationsRow.class))
                .list();

        final List<ListProjectPolicyViolationsRow> resultRows =
                rows.size() > query.limit() ? rows.subList(0, query.limit()) : rows;

        final ListProjectPolicyViolationsQuery.PageToken nextPageToken;
        if (rows.size() > query.limit()) {
            final ListProjectPolicyViolationsRow lastRow = resultRows.getLast();
            nextPageToken = new ListProjectPolicyViolationsQuery.PageToken(
                    lastRow.id(),
                    sortBy == SortBy.TIMESTAMP ? ChronoUnit.MICROS.between(Instant.EPOCH, lastRow.timestamp()) : null,
                    sortBy == SortBy.VIOLATION_STATE ? violationStateRank(lastRow.policyViolationState()) : null,
                    switch (sortBy) {
                        case TYPE -> lastRow.type().name();
                        case POLICY_NAME -> lastRow.policyName();
                        case COMPONENT_NAME -> lastRow.componentName();
                        case TIMESTAMP, VIOLATION_STATE -> null;
                    },
                    sortBy,
                    sortDirection,
                    totalCount);
        } else {
            nextPageToken = null;
        }

        return new Page<>(resultRows, pageTokenEncoder.encode(nextPageToken), totalCount);
    }

    /// Mirrors the severity order of the {@code VIOLATION_STATE} sort expression.
    private static int violationStateRank(Policy.ViolationState violationState) {
        return switch (violationState) {
            case INFO -> 0;
            case WARN -> 1;
            case FAIL -> 2;
        };
    }
}

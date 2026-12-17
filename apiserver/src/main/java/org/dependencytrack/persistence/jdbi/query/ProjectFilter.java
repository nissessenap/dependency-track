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
package org.dependencytrack.persistence.jdbi.query;

import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/// Project filters shared by queries that narrow results to a subset of the portfolio,
/// so that the same filter parameters select the same projects everywhere.
///
/// @param tagsAll  Projects must have *all* of these tags (exact match, case-insensitive).
/// @param teamsAny Projects must be assigned to *any* of these teams (exact match, case-insensitive).
/// @param isLatest Projects must have this latest-version flag.
/// @since 5.3.0
public record ProjectFilter(
        @Nullable List<String> tagsAll,
        @Nullable List<String> teamsAny,
        @Nullable Boolean isLatest) {

    public static final ProjectFilter NONE = new ProjectFilter(null, null, null);

    /// Appends conditions on the `"PROJECT"` table, and the parameters they bind.
    public void appendTo(List<String> whereConditions, Map<String, Object> queryParams) {
        if (tagsAll != null) {
            for (int i = 0; i < tagsAll.size(); i++) {
                final String paramName = "tagFilter" + i;
                whereConditions.add("""
                        EXISTS (
                          SELECT 1
                            FROM "PROJECTS_TAGS"
                           INNER JOIN "TAG"
                              ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                           WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                             AND LOWER("TAG"."NAME") = LOWER(:%s)
                        )""".formatted(paramName));
                queryParams.put(paramName, tagsAll.get(i));
            }
        }
        if (teamsAny != null && !teamsAny.isEmpty()) {
            whereConditions.add("""
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT_ACCESS_TEAMS"
                       INNER JOIN "TEAM"
                          ON "TEAM"."ID" = "PROJECT_ACCESS_TEAMS"."TEAM_ID"
                       WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                         AND LOWER("TEAM"."NAME") = ANY(:teams)
                    )""");
            queryParams.put(
                    "teams",
                    teamsAny.stream().map(name -> name.toLowerCase(Locale.ROOT)).toArray(String[]::new));
        }
        if (isLatest != null) {
            whereConditions.add(isLatest ? "\"PROJECT\".\"IS_LATEST\"" : "NOT \"PROJECT\".\"IS_LATEST\"");
        }
    }
}

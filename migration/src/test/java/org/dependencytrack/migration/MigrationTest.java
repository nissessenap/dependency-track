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
package org.dependencytrack.migration;

import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;

@Testcontainers
class MigrationTest {

    @Container
    private final PostgreSQLContainer postgresContainer = new PostgreSQLContainer(
                    DockerImageName.parse("postgres:14-alpine"))
            .withCommand("postgres", "-c", "fsync=off", "-c", "full_page_writes=off")
            .withTmpFs(Map.of("/var/lib/postgresql/data", "rw"));

    @Test
    void shouldExecuteMigration() {
        final var dataSource = new PGSimpleDataSource();
        dataSource.setUrl(postgresContainer.getJdbcUrl());
        dataSource.setUser(postgresContainer.getUsername());
        dataSource.setPassword(postgresContainer.getPassword());

        final var executor = new MigrationExecutor(dataSource);
        assertThatNoException().isThrownBy(executor::execute);

        // Re-running must be a no-op (idempotent).
        assertThatNoException().isThrownBy(executor::execute);
    }

    @Test
    void shouldDisableJitForMetricsUpdateProcedures() throws Exception {
        final var dataSource = new PGSimpleDataSource();
        dataSource.setUrl(postgresContainer.getJdbcUrl());
        dataSource.setUser(postgresContainer.getUsername());
        dataSource.setPassword(postgresContainer.getPassword());

        new MigrationExecutor(dataSource).execute();

        final var configByProcedure = new HashMap<String, String>();
        try (final Connection connection = dataSource.getConnection();
                final Statement statement = connection.createStatement();
                final ResultSet rs = statement.executeQuery("""
                     SELECT "proname"
                          , ARRAY_TO_STRING("proconfig", ',')
                       FROM "pg_proc"
                      WHERE "proname" IN ('UPDATE_PROJECT_METRICS', 'UPDATE_COMPONENT_METRICS')
                     """)) {
            while (rs.next()) {
                configByProcedure.put(rs.getString(1), rs.getString(2));
            }
        }

        // JIT compilation of the metrics queries takes longer than executing them.
        assertThat(configByProcedure)
                .containsOnly(
                        Map.entry("UPDATE_PROJECT_METRICS", "jit=off"),
                        Map.entry("UPDATE_COMPONENT_METRICS", "jit=off"));
    }
}

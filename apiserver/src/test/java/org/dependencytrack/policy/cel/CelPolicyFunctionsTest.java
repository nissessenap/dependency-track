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
package org.dependencytrack.policy.cel;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.dependencytrack.proto.policy.v1.Component;
import org.dependencytrack.proto.policy.v1.VersionDistance;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import static org.assertj.core.api.Assertions.assertThat;

class CelPolicyFunctionsTest {

    private final Logger logger = (Logger) LoggerFactory.getLogger(CelPolicyFunctions.class);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Level previousLevel;

    @BeforeEach
    void beforeEach() {
        previousLevel = logger.getLevel();
        logger.setLevel(Level.WARN);
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void afterEach() {
        logger.detachAppender(appender);
        logger.setLevel(previousLevel);
    }

    // These are expected states for most components (e.g. no repository metadata fetched yet),
    // and are hit once per component per policy evaluation. They must not be logged at WARN.
    @ParameterizedTest
    @ValueSource(strings = {"", "pkg:generic/acme/foo@1.0.0", "pkg:maven/acme/foo@1.0.0"})
    void matchesVersionDistanceShouldNotWarnForExpectedMissingData(String purl) {
        final var component = Component.newBuilder().setVersion("1.0.0");
        if (!purl.isEmpty()) {
            component.setPurl(purl);
        }

        final boolean result = CelPolicyFunctions.matchesVersionDistance(
                component.build(),
                ">=",
                VersionDistance.newBuilder().setMajor("1").build());

        assertThat(result).isFalse();
        assertThat(appender.list).isEmpty();
    }
}

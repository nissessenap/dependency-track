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

import dev.cel.runtime.CelEvaluationException;
import org.dependencytrack.policy.cel.CelPolicyCompiler.CacheMode;
import org.dependencytrack.proto.policy.v1.Component;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class CelPolicyMatchesTest {

    private final CelPolicyCompiler compiler = new CelPolicyCompiler(CelPolicyType.COMPONENT);

    private boolean eval(String expression, String name) throws CelEvaluationException {
        return compiler.compile(expression, CacheMode.NO_CACHE)
                .execute(
                        Map.of("component", Component.newBuilder().setName(name).build()));
    }

    // Pins the semantics of the standard CEL matches function (RE2, partial match),
    // in both receiver and global call style.
    @ParameterizedTest
    @CsvSource({
        "foobar, ^foo, true",
        "foobar, oba, true",
        "foobar, ^bar, false",
        "foobar, ^foobar$, true",
        "FOOBAR, (?i)^foo, true",
        "pkg:maven/acme/foo, '^pkg:(maven|npm)/.*', true",
    })
    void shouldMatchLikeStandardCel(String name, String regex, boolean expected) throws Exception {
        assertThat(eval("component.name.matches(\"%s\")".formatted(regex), name))
                .isEqualTo(expected);
        assertThat(eval("matches(component.name, \"%s\")".formatted(regex), name))
                .isEqualTo(expected);
    }

    @Test
    void shouldFailEvaluationForInvalidRegex() {
        assertThatExceptionOfType(CelEvaluationException.class)
                .isThrownBy(() -> eval("component.name.matches(\"(\")", "foo"));
        assertThatExceptionOfType(CelEvaluationException.class)
                .isThrownBy(() -> eval("component.name.matches(component.name)", "("));
    }

    @Test
    void shouldCompileEachPatternOnlyOnce() throws Exception {
        final String regex = "^cached-pattern-[0-9]+$";
        assertThat(CelPolicyMatchesFunction.cachedPattern(regex)).isNull();

        assertThat(eval("component.name.matches(\"%s\")".formatted(regex), "cached-pattern-1"))
                .isTrue();
        final var compiled = CelPolicyMatchesFunction.cachedPattern(regex);
        assertThat(compiled).isNotNull();

        assertThat(eval("matches(component.name, \"%s\")".formatted(regex), "cached-pattern-2"))
                .isTrue();
        assertThat(eval("component.name.matches(\"%s\")".formatted(regex), "other"))
                .isFalse();
        assertThat(CelPolicyMatchesFunction.cachedPattern(regex)).isSameAs(compiled);
    }
}

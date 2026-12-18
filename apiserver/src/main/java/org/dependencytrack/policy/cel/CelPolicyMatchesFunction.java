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

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.google.re2j.Pattern;
import dev.cel.common.CelOptions;
import dev.cel.runtime.CelFunctionBinding;
import dev.cel.runtime.CelStandardFunctions;
import dev.cel.runtime.CelStandardFunctions.StandardFunction;
import dev.cel.runtime.RuntimeHelpers;
import org.jspecify.annotations.Nullable;

import java.util.List;

/// Replacement for CEL's standard `matches` function that reuses compiled regex patterns.
///
/// The standard implementation compiles the RE2J pattern on every call. Policy conditions
/// typically use a literal pattern and are evaluated for every component of every project,
/// so the same pattern was compiled over and over again.
///
/// Matching semantics and errors are those of the standard implementation,
/// because both delegate to {@link RuntimeHelpers}.
final class CelPolicyMatchesFunction {

    /// Options of the policy runtime. Same as the default of the standard runtime builder,
    /// and set explicitly by {@link CelPolicyType} so both stay in sync.
    static final CelOptions OPTIONS = CelOptions.current().build();

    /// Standard runtime functions without `matches`, which {@link #BINDINGS} provides instead.
    ///
    /// The runtime rejects duplicate overload IDs, so the standard `matches` must be excluded.
    /// Unlike the default standard environment, this set is not filtered by {@link CelOptions}
    /// (e.g. heterogeneous numeric comparisons). The extra bindings are unreachable,
    /// because the type checker only emits overload IDs that the compiler declares.
    static final CelStandardFunctions STANDARD_FUNCTIONS = CelStandardFunctions.newBuilder()
            .excludeFunctions(StandardFunction.MATCHES)
            .build();

    /// Bindings for the standard `matches` overload IDs.
    static final List<CelFunctionBinding> BINDINGS = List.of(
            CelFunctionBinding.from("matches", String.class, String.class, CelPolicyMatchesFunction::matches),
            CelFunctionBinding.from("matches_string", String.class, String.class, CelPolicyMatchesFunction::matches));

    // Patterns come from policy conditions, so there are few of them. The bound only
    // protects against expressions that build patterns dynamically.
    private static final Cache<String, Pattern> PATTERNS =
            Caffeine.newBuilder().maximumSize(1000).build();

    private CelPolicyMatchesFunction() {}

    private static boolean matches(String string, String regex) {
        // Invalid patterns throw and are not cached, like before.
        final Pattern pattern = PATTERNS.get(regex, r -> RuntimeHelpers.compileRegexPattern(r, OPTIONS));
        return RuntimeHelpers.matches(string, pattern, OPTIONS);
    }

    static @Nullable Pattern cachedPattern(String regex) {
        return PATTERNS.getIfPresent(regex);
    }
}

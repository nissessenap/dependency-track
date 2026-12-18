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
package org.dependencytrack.model;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/// Parsed form of a persisted purl string, cached in a transient field of the owning model object.
///
/// Parsing a purl is comparatively expensive, and `getPurl()` is called several times
/// per object during BOM import and REST serialization. The cache is keyed by the source
/// string rather than invalidated in setters, so it stays correct when the persistence
/// layer (DataNucleus, Jdbi field mappers) writes the field directly.
///
/// The record is immutable, so a racy read of the cache field sees either a complete
/// entry or a stale one that fails the key check; the worst case is a redundant parse.
///
/// @since 5.3.0
record ParsedPurl(@Nullable String value, @Nullable PackageURL purl) {

    private static final ParsedPurl NONE = new ParsedPurl(null, null);

    static ParsedPurl of(@Nullable String value, @Nullable ParsedPurl cached) {
        if (cached != null && Objects.equals(cached.value(), value)) {
            return cached;
        }
        if (value == null) {
            return NONE;
        }
        try {
            return new ParsedPurl(value, new PackageURL(value));
        } catch (MalformedPackageURLException e) {
            return new ParsedPurl(value, null);
        }
    }
}

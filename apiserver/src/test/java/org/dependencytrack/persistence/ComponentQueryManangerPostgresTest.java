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
package org.dependencytrack.persistence;

import alpine.persistence.OrderDirection;
import alpine.persistence.PaginatedResult;
import alpine.persistence.Pagination;
import alpine.resources.AlpineRequest;
import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentOccurrence;
import org.dependencytrack.model.ExternalReference;
import org.dependencytrack.model.License;
import org.dependencytrack.model.OrganizationalContact;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.RepositoryType;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadata;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadataDao;
import org.dependencytrack.pkgmetadata.PackageMetadata;
import org.dependencytrack.pkgmetadata.PackageMetadataDao;
import org.dependencytrack.util.PurlUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.junit.jupiter.params.provider.Arguments.arguments;

public class ComponentQueryManangerPostgresTest extends PersistenceCapableTest {

    @Test
    public void testGetAllComponents() throws Exception {

        final Project project = prepareProject();
        var components = qm.getComponents(project, false, false, false);
        assertThat(components.getTotal()).isEqualTo(1000);
    }

    @Test
    public void testGetOutdatedComponents() throws Exception {

        final Project project = prepareProject();
        var components = qm.getComponents(project, false, true, false);
        assertThat(components.getTotal()).isEqualTo(200);
    }

    @Test
    public void testGetDirectComponents() throws Exception {

        final Project project = prepareProject();
        var components = qm.getComponents(project, false, false, true);
        assertThat(components.getTotal()).isEqualTo(100);
    }

    @Test
    public void getUngroupedOutdatedComponentsTest() throws Exception {

        final Project project = prepareProjectUngroupedComponents();
        var components = qm.getComponents(project, false, true, false);
        assertThat(components.getTotal()).isEqualTo(7);
    }

    @Test
    public void testGetOutdatedDirectComponents() throws Exception {

        final Project project = prepareProject();
        var components = qm.getComponents(project, true, true, true);
        assertThat(components.getTotal()).isEqualTo(75);
    }

    @Test
    public void getUngroupedOutdatedDirectComponentsTest() throws Exception {
        final Project project = prepareProjectUngroupedComponents();
        var components = qm.getComponents(project, true, true, true);
        assertThat(components.getTotal()).isEqualTo(4);
    }

    @Test
    public void getComponentsShouldOrderByNameThenVersionDescendingThenIdByDefault() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(project, null, null, null, null, false);

        assertThat(componentNames(result))
                .containsExactly("a@2", "a@1#1", "a@1#2", "a@1#3", "b@3", "b@1", "c@2", "c@1", "d@1");
        assertThat(result.getTotal()).isEqualTo(9);
    }

    @Test
    public void getComponentsShouldOrderByOccurrenceCount() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(
                project,
                null,
                "occurrenceCount",
                OrderDirection.DESCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 0, 3),
                false);

        assertThat(componentNames(result)).containsExactly("c@2", "a@1#2", "b@3");
        assertThat(result.getTotal()).isEqualTo(9);
        assertThat(result.getList(Component.class))
                .extracting(Component::getOccurrenceCount)
                .containsExactly(3L, 2L, 2L);
    }

    @Test
    public void getComponentsShouldOrderByOccurrenceCountCaseInsensitively() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(
                project,
                null,
                "OCCURRENCECOUNT",
                OrderDirection.DESCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 0, 3),
                false);

        assertThat(componentNames(result)).containsExactly("c@2", "a@1#2", "b@3");
    }

    @Test
    public void getComponentsShouldApplyOnlyOutdatedToPageAndTotal() throws Exception {
        final Project project = prepareProject();

        final PaginatedResult result = getComponents(
                project,
                null,
                "name",
                OrderDirection.ASCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 10, 5),
                true,
                false);

        assertThat(result.getTotal()).isEqualTo(200);
        assertThat(result.getList(Component.class))
                .hasSize(5)
                .extracting(component -> Integer.parseInt(component.getName().substring("component-name-".length())))
                .allSatisfy(i -> assertThat(i).isBetween(25, 224));
    }

    static Stream<Arguments> orderings() {
        return Stream.of(null, "name", "version", "group", "lastInheritedRiskScore", "occurrenceCount", "unknownField")
                .flatMap(orderBy -> Stream.of(
                        arguments(orderBy, OrderDirection.ASCENDING),
                        arguments(orderBy, OrderDirection.DESCENDING),
                        arguments(orderBy, OrderDirection.UNSPECIFIED)));
    }

    @ParameterizedTest
    @MethodSource("orderings")
    public void getComponentsShouldReturnPagesConsistentWithUnpaginatedResult(
            final String orderBy, final OrderDirection direction) {
        final Project project = prepareSortableProject();

        final PaginatedResult unpaginated = getComponents(project, null, orderBy, direction, null, false);
        assertThat(unpaginated.getTotal()).isEqualTo(9);

        final var paged = new ArrayList<String>();
        final var pageSizes = new ArrayList<Integer>();
        for (int offset = 0; offset < 9; offset += 4) {
            final PaginatedResult page = getComponents(
                    project, null, orderBy, direction, new Pagination(Pagination.Strategy.OFFSET, offset, 4), false);
            assertThat(page.getTotal()).isEqualTo(9);
            paged.addAll(componentNames(page));
            pageSizes.add(componentNames(page).size());
        }

        assertThat(pageSizes).containsExactly(4, 4, 1);
        if ("unknownField".equals(orderBy)) {
            // No ORDER BY, so pages are not guaranteed to partition the result.
            assertThat(componentNames(unpaginated))
                    .containsExactlyInAnyOrder("a@1#1", "a@1#2", "a@1#3", "a@2", "b@1", "b@3", "c@1", "c@2", "d@1");
        } else {
            assertThat(paged).containsExactlyElementsOf(componentNames(unpaginated));
        }
    }

    @Test
    public void getComponentsShouldApplyNameFilterToPageAndTotal() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(
                project,
                "A",
                "version",
                OrderDirection.DESCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 1, 2),
                false);

        assertThat(componentNames(result)).containsExactly("a@1#1", "a@1#2");
        assertThat(result.getTotal()).isEqualTo(4);
    }

    @Test
    public void getComponentsShouldApplyFilterToGroup() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(project, "GX", "name", OrderDirection.ASCENDING, null, false);

        assertThat(componentNames(result)).containsExactly("a@1#1", "c@2");
        assertThat(result.getTotal()).isEqualTo(2);
    }

    @Test
    public void getComponentsShouldApplyOnlyDirectToPageAndTotal() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(
                project,
                null,
                "name",
                OrderDirection.DESCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 0, 1),
                true);

        assertThat(componentNames(result)).containsExactly("d@1");
        assertThat(result.getTotal()).isEqualTo(2);
    }

    @Test
    public void getComponentsShouldReturnEmptyResultWhenOffsetIsBeyondLastPage() {
        final Project project = prepareSortableProject();

        final PaginatedResult result =
                getComponents(project, null, null, null, new Pagination(Pagination.Strategy.OFFSET, 9, 4), false);

        assertThat(result.getList(Component.class)).isEmpty();
        assertThat(result.getTotal()).isZero();
    }

    @Test
    public void getComponentsShouldMapAllColumnsOfPagedRows() {
        final Project project = prepareSortableProject();

        final PaginatedResult result = getComponents(
                project,
                null,
                "lastInheritedRiskScore",
                OrderDirection.DESCENDING,
                new Pagination(Pagination.Strategy.OFFSET, 0, 1),
                false);

        final Component component = result.getList(Component.class).getFirst();
        assertThat(component.getName()).isEqualTo("b");
        assertThat(component.getVersion()).isEqualTo("3");
        assertThat(component.getDescription()).isEqualTo("b@3");
        assertThat(component.getLastInheritedRiskScore()).isEqualTo(9.0);
        assertThat(component.getProject().getUuid()).isEqualTo(project.getUuid());
        assertThat(component.getProject().getName()).isEqualTo("Sortable Application");
        assertThat(component.getResolvedLicense()).isNotNull();
        assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo("sortable-license");
    }

    private PaginatedResult getComponents(
            final Project project,
            final String filter,
            final String orderBy,
            final OrderDirection orderDirection,
            final Pagination pagination,
            final boolean onlyDirect) {
        return getComponents(project, filter, orderBy, orderDirection, pagination, false, onlyDirect);
    }

    private PaginatedResult getComponents(
            final Project project,
            final String filter,
            final String orderBy,
            final OrderDirection orderDirection,
            final Pagination pagination,
            final boolean onlyOutdated,
            final boolean onlyDirect) {
        final var request = new AlpineRequest(null, pagination, filter, orderBy, orderDirection);
        return new QueryManager(qm.getPersistenceManager(), request)
                .getComponents(project, false, onlyOutdated, onlyDirect);
    }

    private static List<String> componentNames(final PaginatedResult result) {
        return result.getList(Component.class).stream()
                .map(Component::getDescription)
                .toList();
    }

    /**
     * Components are labelled via their description ({@code name@version}, plus {@code #n} for exact duplicates),
     * persisted in label order so that IDs ascend in that order.
     */
    private Project prepareSortableProject() {
        final Project project = qm.createProject("Sortable Application", null, null, null, null, null, null, false);
        final Project otherProject = qm.createProject("Other Application", null, null, null, null, null, null, false);

        final var license = new License();
        license.setLicenseId("sortable-license");
        license.setName("Sortable License");
        qm.persist(license);

        // label, name, version, group, risk score, occurrences
        final Object[][] rows = {
            {"a@1#1", "a", "1", "gx", 1.0, 0},
            {"a@1#2", "a", "1", null, 5.0, 2},
            {"a@1#3", "a", "1", "g2", 5.0, 0},
            {"a@2", "a", "2", "g1", 0.0, 1},
            {"b@1", "b", "1", null, 2.0, 0},
            {"b@3", "b", "3", "g1", 9.0, 2},
            {"c@1", "c", "1", "g3", 3.0, 0},
            {"c@2", "c", "2", "gx", 3.0, 3},
            {"d@1", "d", "1", "g4", 0.0, 1},
        };
        final var directDependencies = new ArrayList<String>();
        for (final Object[] row : rows) {
            final var component = new Component();
            component.setProject(project);
            component.setDescription((String) row[0]);
            component.setName((String) row[1]);
            component.setVersion((String) row[2]);
            component.setGroup((String) row[3]);
            component.setLastInheritedRiskScore((Double) row[4]);
            component.setResolvedLicense(license);
            qm.persist(component);
            for (int i = 0; i < (int) row[5]; i++) {
                final var occurrence = new ComponentOccurrence();
                occurrence.setComponent(component);
                occurrence.setLocation("/" + row[0] + "/" + i);
                qm.persist(occurrence);
            }
            if ("a@2".equals(row[0]) || "d@1".equals(row[0])) {
                directDependencies.add("{\"uuid\":\"" + component.getUuid() + "\"}");
            }
        }

        final var otherComponent = new Component();
        otherComponent.setProject(otherProject);
        otherComponent.setName("a");
        otherComponent.setVersion("1");
        otherComponent.setDescription("other");
        qm.persist(otherComponent);

        project.setDirectDependencies("[" + String.join(",", directDependencies) + "]");
        qm.persist(project);
        return project;
    }

    private Project prepareProject() throws Exception {
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, null, false);
        final List<String> directDepencencies = new ArrayList<>();
        final List<PackageMetadata> metadataList = new ArrayList<>();
        final List<PackageArtifactMetadata> artifactMetadataList = new ArrayList<>();
        // Generate 1000 dependencies
        for (int i = 0; i < 1000; i++) {
            Component component = new Component();
            component.setProject(project);
            component.setGroup("component-group");
            component.setName("component-name-" + i);
            component.setVersion(i + ".0");
            if (i == 0) {
                var er = new ExternalReference();
                er.setUrl("https://github.com/thinkcmf/thinkcmf/issues/736");
                component.setExternalReferences(List.of(er));
            }
            component.setPurl(new PackageURL(
                    RepositoryType.MAVEN.toString(),
                    "component-group",
                    "component-name-" + i,
                    String.valueOf(i) + ".0",
                    null,
                    null));
            component = qm.createComponent(component, false);
            // direct depencencies
            if (i < 100) {
                // 100 direct depencencies, 900 transitive depencencies
                directDepencencies.add("{\"uuid\":\"" + component.getUuid() + "\"}");
            }
            // Recent & Outdated
            if ((i >= 25) && (i < 225)) {
                // 100 outdated components, 75 of these are direct dependencies, 25 transitive
                metadataList.add(new PackageMetadata(
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        String.valueOf(i + 1) + ".0",
                        null,
                        Instant.now(),
                        null,
                        null));
                artifactMetadataList.add(new PackageArtifactMetadata(
                        component.getPurl(),
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        Instant.now()));
            } else if (i < 500) {
                // 300 recent components, 25 of these are direct dependencies
                metadataList.add(new PackageMetadata(
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        String.valueOf(i) + ".0",
                        null,
                        Instant.now(),
                        null,
                        null));
                artifactMetadataList.add(new PackageArtifactMetadata(
                        component.getPurl(),
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        Instant.now()));
            } else {
                // 500 components with no metadata, all transitive dependencies
            }
        }
        useJdbiHandle(handle -> {
            new PackageMetadataDao(handle).upsertAll(metadataList);
            new PackageArtifactMetadataDao(handle).upsertAll(artifactMetadataList);
        });
        project.setDirectDependencies("[" + String.join(",", directDepencencies.toArray(new String[0])) + "]");
        return project;
    }

    /**
     * (Regression-)Test for ensuring that all data is mapped in the project component
     */
    @Test
    public void testMappingComponentProjectionWithAllFields() throws Exception {
        final var project = new Project();
        project.setUuid(UUID.fromString("d7173786-60aa-4a4f-a950-c92fe6422307"));
        project.setGroup("projectGroup");
        project.setName("projectName");
        project.setVersion("projectVersion");
        project.setClassifier(Classifier.APPLICATION);
        project.setInactiveSince(null);
        project.setCpe("projectCpe");
        project.setPurl("projectPurl");
        project.setSwidTagId("projectSwidTagId");
        List<OrganizationalContact> authors = new ArrayList<>();
        authors.add(new OrganizationalContact() {
            {
                setName("projectAuthor");
            }
        });
        project.setAuthors(authors);
        project.setDescription("projectDescription");
        project.setDirectDependencies("[{\"uuid\":\"7e5f6465-d2f2-424f-b1a4-68d186fa2b46\"}]");
        project.setExternalReferences(List.of(new ExternalReference()));
        project.setLastBomImport(new java.util.Date());
        project.setLastBomImportFormat("projectBomFormat");
        project.setLastInheritedRiskScore(7.7);
        project.setPublisher("projectPublisher");
        qm.persist(project);

        final var license = new License();
        license.setUuid(UUID.fromString("dc9876c2-0adc-422b-9f71-3ca78285f138"));
        license.setLicenseId("resolvedLicenseId");
        license.setName("resolvedLicenseName");
        license.setOsiApproved(true);
        license.setFsfLibre(true);
        license.setCustomLicense(true);
        qm.persist(license);

        final var component = new Component();
        component.setProject(project);
        component.setUuid(UUID.fromString("7e5f6465-d2f2-424f-b1a4-68d186fa2b46"));
        component.setGroup("componentGroup");
        component.setName("componentName");
        List<OrganizationalContact> componentAuthors = new ArrayList<>();
        componentAuthors.add(new OrganizationalContact() {
            {
                setName("componentAuthor");
            }
        });
        component.setAuthors(componentAuthors);
        component.setVersion("1.0");
        component.setDescription("componentDescription");
        component.setClassifier(Classifier.LIBRARY);
        component.setCopyright("componentCopyright");
        component.setCpe("componentCpe");
        component.setPurl("pkg:maven/a/b@1.0");
        component.setPublisher("componentPublisher");
        component.setPurlCoordinates("componentPurlCoordinates");
        component.setDirectDependencies("[]");
        component.setExtension("componentExtension");
        component.setExternalReferences(List.of(new ExternalReference()));
        component.setFilename("componentFilename");
        component.setLastInheritedRiskScore(5.5);
        component.setSwidTagId("componentSwidTagId");
        component.setInternal(true);
        component.setNotes("componentText");
        component.setMd5("componentMd5");
        component.setSha1("componentSha1");
        component.setSha256("componentSha256");
        component.setSha384("componentSha384");
        component.setSha512("componentSha512");
        component.setSha3_256("componentSha3_256");
        component.setSha3_384("componentSha3_384");
        component.setSha3_512("componentSha3_512");
        component.setBlake2b_256("componentBlake2b_256");
        component.setBlake2b_384("componentBlake2b_384");
        component.setBlake2b_512("componentBlake2b_512");
        component.setBlake3("componentBlake3");
        component.setLicense("componentLicenseName");
        component.setLicenseExpression("componentLicenseExpression");
        component.setLicenseUrl("componentLicenseUrl");
        component.setResolvedLicense(license);
        qm.persist(component);

        useJdbiHandle(handle -> {
            new PackageMetadataDao(handle)
                    .upsertAll(List.of(new PackageMetadata(
                            new PackageURL("pkg:maven/a/b"),
                            "2.0",
                            Instant.ofEpochMilli(220),
                            Instant.ofEpochMilli(222),
                            null,
                            null)));

            new PackageArtifactMetadataDao(handle)
                    .upsertAll(List.of(new PackageArtifactMetadata(
                            new PackageURL("pkg:maven/a/b@1.0"),
                            new PackageURL("pkg:maven/a/b"),
                            null,
                            null,
                            null,
                            null,
                            Instant.ofEpochMilli(222),
                            null,
                            null,
                            Instant.now())));
        });

        var components = qm.getComponents(project, false, true, false);
        assertThat(components.getTotal()).isEqualTo(1);
    }

    /**
     * Generate a project with ungrouped dependencies
     * @return A project with 10 dependencies: <ul>
     * <li>7 outdated dependencies</li>
     * <li>3 recent dependencies</li></ul>
     * @throws MalformedPackageURLException
     */
    private Project prepareProjectUngroupedComponents() throws Exception {
        final Project project = qm.createProject("Ungrouped Application", null, null, null, null, null, null, false);
        final List<String> directDepencencies = new ArrayList<>();
        final List<PackageMetadata> metadataList = new ArrayList<>();
        final List<PackageArtifactMetadata> artifactMetadataList = new ArrayList<>();
        // Generate 10 dependencies
        for (int i = 0; i < 10; i++) {
            Component component = new Component();
            component.setProject(project);
            component.setName("component-name-" + i);
            component.setVersion(String.valueOf(i) + ".0");
            component.setPurl(new PackageURL(
                    RepositoryType.PYPI.toString(), null, "component-name-" + i, String.valueOf(i) + ".0", null, null));
            component = qm.createComponent(component, false);
            // direct depencencies
            if (i < 4) {
                // 4 direct depencencies, 6 transitive depencencies
                directDepencencies.add("{\"uuid\":\"" + component.getUuid() + "\"}");
            }
            // Recent & Outdated
            if ((i < 7)) {
                metadataList.add(new PackageMetadata(
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        String.valueOf(i + 1) + ".0",
                        null,
                        Instant.now(),
                        null,
                        null));
            } else {
                metadataList.add(new PackageMetadata(
                        PurlUtil.silentPurlPackageOnly(component.getPurl()),
                        String.valueOf(i) + ".0",
                        null,
                        Instant.now(),
                        null,
                        null));
            }
            artifactMetadataList.add(new PackageArtifactMetadata(
                    component.getPurl(),
                    PurlUtil.silentPurlPackageOnly(component.getPurl()),
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    Instant.now()));
        }
        useJdbiHandle(handle -> {
            new PackageMetadataDao(handle).upsertAll(metadataList);
            new PackageArtifactMetadataDao(handle).upsertAll(artifactMetadataList);
        });
        project.setDirectDependencies("[" + String.join(",", directDepencencies.toArray(new String[0])) + "]");
        return project;
    }
}

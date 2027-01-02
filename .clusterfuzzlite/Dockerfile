# The image in which ClusterFuzzLite builds the fuzz targets (.github/workflows/fuzzing.yml). The tag belongs to
# base_os_version in project.yaml.
FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04
COPY . $SRC/partnerit
WORKDIR $SRC/partnerit
COPY .clusterfuzzlite/build.sh $SRC/

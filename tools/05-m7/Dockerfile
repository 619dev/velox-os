ARG BASE
FROM ${BASE}
COPY *.deb /gui/
RUN dpkg -i /gui/*.deb && qemu-system-aarch64 -display help | grep gtk

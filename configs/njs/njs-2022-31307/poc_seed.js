function main() {
    const a4 = String.fromCodePoint(6631);
    const a7 = Object(a4);
    const a9 = [65537, a7, "c"];
    const a10 = Object.setPrototypeOf(a7, a9);
    const a11 = a10.lastIndexOf(a4, ...-1000000000.0);
}
main();
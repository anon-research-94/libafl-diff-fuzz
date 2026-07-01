function main() {
    const a3 = [42881,0];
    function a5(a6,a7) {
        const a8 = {"get":a7,"set":a7};
        const a11 = {"get":a7};
        const a12 = Object.defineProperty(a8,"set",a11);
        const a13 = Object.defineProperty(a3,1,a8);
    }
    const a14 = a5(RangeError,a5);
}
main();
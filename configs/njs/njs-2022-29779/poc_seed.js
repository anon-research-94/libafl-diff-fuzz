function main() {
    var empty_arr = {};
    var arr1 = [empty_arr];
    var arr2 = new Uint8Array();
    arr2.__proto__ = arr1;
    var arr3 = arr2.splice(..."bigint");
    Promise.valueOf = arr3;
    var v9 = Array(0x20000000000000);
}
main();
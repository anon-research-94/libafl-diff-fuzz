var array = [];
var funky;
funky = {
  get value() { array[10000000] = 12; }
};
for (var i = 0; i < 10; i++)
  array[i] = i;
array[3] = funky;
'' == JSON.stringify(array);
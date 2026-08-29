// examples/app.bundle.js — webpack acceptance fixture
// Target: bundler webpack, 2 modules; module 423 requires 556; edge 423 -> 556.
(self.webpackChunkacme = self.webpackChunkacme || []).push([
  [42],
  {
    423: function (module, exports, __webpack_require__) {
      "use strict";
      const helper = __webpack_require__(556);
      exports.run = function () {
        return helper.greet("world");
      };
    },
    556: function (module, exports, __webpack_require__) {
      "use strict";
      exports.greet = function (name) {
        return "hello " + name;
      };
    },
  },
]);

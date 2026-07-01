# RQ4.2 repaired-config generation report

- CVEs: 35  |  arms attempted: 70
- created: 70  skipped_markers0: 0  missing_patch: 0  error: 0  no_source_after_filter: 0
- identical-arm CVEs: 9  |  non-source files dropped (build/PoC/generated): 321

| CVE | kept campaign | arm | token | status | markers | dropped |
|-----|---------------|-----|-------|--------|---------|---------|
| exiv2-2017-14859 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 10 | 0 |
| exiv2-2017-14859 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 10 | 0 |
| exiv2-2017-18005 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 8 | 18 |
| exiv2-2017-18005 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 8 | 18 |
| exiv2-2018-19607 | 06-01 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 9 | 0 |
| exiv2-2018-19607 | 06-01 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 3 | 0 |
| exiv2-2020-18899 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 2 | 0 |
| exiv2-2020-18899 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 2 | 0 |
| faad2-2018-20194 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 4 | 22 |
| faad2-2018-20194 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 4 | 0 |
| faad2-2018-20361 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 22 |
| faad2-2018-20361 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 2 | 22 |
| gpac-2022-1795 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2022-1795 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 5 | 0 |
| gpac-2022-2454 | 06-09 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 11 | 0 |
| gpac-2022-2454 | 06-09 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 11 | 0 |
| gpac-2023-0760 | 06-06 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2023-0760 | 06-06 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 8 | 0 |
| gpac-2023-0770 | 06-11 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 0 |
| gpac-2023-0770 | 06-11 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 4 | 0 |
| gpac-2023-0819 | 06-11 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2023-0819 | 06-11 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 5 | 0 |
| gpac-2023-2840 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 2 |
| gpac-2023-2840 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 3 | 2 |
| gpac-2023-42298 | 06-09 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2023-42298 | 06-09 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 6 | 0 |
| gpac-2023-4681 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 12 | 7 |
| gpac-2023-4681 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 10 | 0 |
| gpac-2023-4682 | 06-06 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 0 |
| gpac-2023-4682 | 06-06 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 1 | 0 |
| gpac-2023-46927 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2023-46927 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 5 | 0 |
| gpac-2023-46930 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 0 |
| gpac-2023-46930 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 5 | 0 |
| gpac-2023-4721 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 16 | 0 |
| gpac-2023-4721 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 16 | 0 |
| gpac-2023-4754 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 5 | 22 |
| gpac-2023-4754 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 5 | 0 |
| gpac-2023-4755 | 06-06 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 6 | 9 |
| gpac-2023-4755 | 06-06 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 6 | 9 |
| gpac-2023-48011 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 12 | 0 |
| gpac-2023-48011 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 12 | 0 |
| gpac-2023-48013 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 1 | 0 |
| gpac-2023-48013 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 1 | 2 |
| gpac-2023-48014 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 0 |
| gpac-2023-48014 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 3 | 0 |
| gpac-2024-0321 | 06-06 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 19 | 0 |
| gpac-2024-0321 | 06-06 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 19 | 0 |
| imagemagick-2019-17541 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 10 | 0 |
| imagemagick-2019-17541 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 9 | 0 |
| libdwarf-2022-32200 | 06-09 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 1 | 0 |
| libdwarf-2022-32200 | 06-09 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 1 | 0 |
| libdwarf-2022-34299 | 06-09 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 3 | 0 |
| libdwarf-2022-34299 | 06-09 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 3 | 0 |
| libheif-2023-49460 | 06-09 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 18 | 0 |
| libheif-2023-49460 | 06-09 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 19 | 0 |
| libheif-2023-49464 | 06-10 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 7 | 0 |
| libheif-2023-49464 | 06-10 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 7 | 0 |
| matio-2019-20018 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 17 | 3 |
| matio-2019-20018 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 8 | 3 |
| matio-2019-9036 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 1 | 0 |
| matio-2019-9036 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 1 | 0 |
| openjpeg-2016-10507 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 13 | 15 |
| openjpeg-2016-10507 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 12 | 15 |
| openjpeg-2016-7445 | 06-06 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 12 | 34 |
| openjpeg-2016-7445 | 06-06 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 13 | 34 |
| openjpeg-2021-3575 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 17 | 15 |
| openjpeg-2021-3575 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 16 | 15 |
| openjpeg-2024-56827 | 06-02 | arm_a_with_fuzzing | rq4-oh-5.2-fuzz | created | 11 | 16 |
| openjpeg-2024-56827 | 06-02 | arm_b_without_fuzzing | rq4-oh-5.2-nofuzz | created | 11 | 16 |
